# Czujka

A local vulnerability sentinel for coding agents.

Czujka runs in the background on your computer. It keeps a local copy of public vulnerability databases and matches it against what your projects use. It answers your coding agent through MCP and you in a browser panel: does what I use have a known flaw, and what should I do about it.

Version 0.0.1a (alpha). Licence MIT. Author: HEXART Sp. z o.o., Paweł Łaźniak.

## Project status

- Version 0.0.1a: alpha, prototype.
- Four internal security reviews and 17 self-check items are done.
- No independent audit yet. It needs one.
- Tested on Windows 11 x64. Linux and macOS have not been tested on live systems.
- It is not a certified protection tool.
- A "clean" result means "no known entries", not "safe".
- Built as a public-interest effort, without a commission and without any claim to a contract.
- Licence MIT. The only condition is that you credit the author.
- Reporting vulnerabilities: [SECURITY.md](SECURITY.md). Component licences: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

The Polish version of this file is [README.md](README.md).

## Who it is for

- A developer who works with a coding agent (Claude Code, Codex, Cursor, Gemini CLI and others) and wants the agent to check packages before it adds them.
- A team that wants one light: is anything urgent in the project.
- A non-technical person who should see a "what to do" sentence and a link to the source in the panel, without reading identifiers.
- An organisation that needs a tool that sends nothing about its projects outside.

## The rule: Czujka knows about vulnerabilities, not about people

Only requests to download whole public files leave the computer. Every user in the world downloads the same files. A package name, a version, a project path or a scan result never leaves the computer. Matching is done locally, in SQLite.

The server listens only on `127.0.0.1`. There is no telemetry, no error reporting and no account.

## What it does

- **Local databases.** 23 sources are enabled from installation: 19 OSV.dev ecosystems (GHSA, PYSEC, RUSTSEC, GO, malicious packages MAL and others, including Alpine, Rocky Linux, AlmaLinux and Red Hat), CISA KEV, FIRST EPSS, endoflife.date and MITRE CWE. All of them have a clear licence. Off by default, and only a person can switch them on in the panel: the Debian and Ubuntu databases and ENISA EUVD. A scan switches nothing on and fetches nothing extra, so the set of downloaded data does not reveal what you write.
- **Project scanner.** Reads lockfiles and manifests: npm (including `deno.lock`), PyPI, crates.io, Go, Maven, NuGet, Packagist, RubyGems, Hex, Pub, SwiftURL (`Package.resolved`), CocoaPods (`Podfile.lock`), GitHub Actions, and environment files (`Dockerfile`, `.nvmrc`, `.python-version`, `.tool-versions`, `global.json` and others). It matches file names regardless of letter case. Skipped folders (`vendor/`, `build/`, `dist/`, `target/` and similar) are searched by file names up to 3 levels deep, and lockfiles found there are read. It only reads. It runs and installs nothing. A known format it cannot read (for example `bun.lockb` without `bun.lock`, `conan.lock`, `vcpkg.json`, `setup.py` with no list beside it) is reported as a warning and the scan counts as incomplete.
- **117 configuration rules** in 11 areas: Docker, Compose, GitHub Actions, secrets, npm, Python, SSH, nginx, Kubernetes, Terraform, general. Each has a severity and a link to the guidance (CIS, OWASP, vendor documentation). A secret is reported with its type and variable name, never its value.
- **Computer check.** The operating system, runtimes found on `PATH` and installed programs: end of support and KEV entries. Matching by vendor name is a heuristic and always carries a "needs review" label.
- **Priorities P1 to P4** with deadlines of 3, 14, 60 days and "at the next upgrade". Every finding carries a list of reasons.
- **Commit gate.** It has five reasons to close, and every one is named in the answer: `findings` (open findings at `blockAt` or above, P1 by default), `scan.failed` (the scan failed), `scan.incomplete` (the scan did not read everything), `data.missing` (no data for an ecosystem of the project) and `source.vanished` (a file that held packages with open findings is gone; only a person confirms it). A coding agent calls `scan_project` after changing files: a state from before the change does not give it a pass. Silence never means "clean": a file Czujka cannot read and an ecosystem without a public database both close the gate. A project can set its own threshold. `blockAt: never` switches off only the `findings` reason.
- **A malicious package is always P1**, also when the project gives no exact version.
- **Project guidelines** and risk acceptance: a reason and an end date, at most 180 days. Changes go to the log with their author. Through MCP an agent can only tighten the guidelines. It cannot accept a malicious package, a P1 finding or a whole configuration rule, and it can accept the rest at most 5 times per project per day, with a reason of at least 20 characters. Every such acceptance notifies the person.
- **Browser panel** in two modes: simple (one light, a "what to do" list) and specialist (database explorer, advisory card, package card, CycloneDX 1.6 export, outbound traffic, log, self-check). Polish and English, dark and light theme, command palette `Ctrl+K`.
- **MCP server:** 11 tools, 3 prompts, 3 resources. Two transports (HTTP and a stdio bridge), two protocol eras. Description: [docs/MCP.md](docs/MCP.md) (Polish).
- **Connecting agents with one command** for 24 clients: [docs/KLIENCI.md](docs/KLIENCI.md) (Polish).
- **REST API** for the panel and the CLI: [docs/API.md](docs/API.md) (Polish).
- **Self-check** with 17 tests, including canaries, that is packages with a known answer (Log4Shell, lodash, event-stream, requests).
- **System notifications** and autostart (Windows: a Task Scheduler task and a tray icon, Linux: `systemd --user`, macOS: a LaunchAgent).
- **Zero dependencies** in the running program. Only Bun and its built-in modules.

## Quick start

You need [Bun](https://bun.sh).

### Build from source and install

```
bun install
bun scripts/build.ts --target bun-windows-x64
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

On Linux and macOS:

```
bun install
bun scripts/build.ts --target bun-linux-x64
sh scripts/install.sh
```

Other build targets: `bun-linux-arm64`, `bun-darwin-x64`, `bun-darwin-arm64`. Without `--target` the script builds all of them. The result goes to `dist/` together with a `SHA256SUMS` file.

The installer needs no administrator rights. It copies the program to the user's directory, records its SHA-256 hash (the self-check verifies it), adds the directory to `PATH`, installs autostart and starts the daemon.

The first download covers 23 sources. On the development computer the database is about 1.1 GB after the download (state of 2 December 2026). After that Czujka downloads increments, and a full dump of each OSV ecosystem at least once every 7 days.

### Development run

```
bun install
bun src/cli/main.ts daemon
```

The daemon runs in the foreground and listens on `http://127.0.0.1:47650`. In a second terminal you use `bun src/cli/main.ts <command>`.

### Panel

```
czujka open
```

The command opens the panel in the browser with a one-time login code (128 bits, 60 seconds, single use). The panel address is `http://127.0.0.1:47650`. The panel uses no cookies: the session is a secret kept in the memory of the tab (`sessionStorage`), which expires after 12 hours without activity and after 7 days at the latest.

## Connect an agent with one command

```
czujka clients
czujka connect claude-code
```

`czujka clients` shows which agents Czujka sees on this computer and how it connects them. `czujka connect` adds an entry to the agent's configuration and makes a backup of the file. It changes only its own `czujka` entry. Then restart the agent.

- `czujka connect --all` connects every detected agent.
- `--dry-run` shows what would be written and changes nothing.
- `--rules` adds a short standing rule to the agent's instruction file (where the client has one).
- `--http` selects the HTTP transport instead of the default stdio bridge. The entry then contains the token, so the command warns about it and (Linux, macOS) gives the file owner-only permissions. After `czujka token rotate` such entries must be created again.
- `czujka disconnect <client>` removes the entry.

The default is the stdio bridge (`czujka mcp`). It does not require copying the token into other people's configuration files. Details and manual configuration: [docs/KLIENCI.md](docs/KLIENCI.md) (Polish).

## First check

```
czujka check npm lodash 4.17.20
```

Real output from the running development daemon (2 December 2026, `CZUJKA_LANG=en`):

```
Vulnerable: lodash 4.17.20 (npm). Hits: 4.

Id                   Severity  KEV  EPSS  Fix      Source
GHSA-35jh-r3h4-6jhm  high           21%   4.17.21  https://github.com/advisories/GHSA-35jh-r3h4-6jhm
GHSA-r5fr-rjxr-66jc  high           3%    4.18.0   https://github.com/advisories/GHSA-r5fr-rjxr-66jc
GHSA-29mw-wpgm-hmr9  medium         7%    4.17.21  https://github.com/advisories/GHSA-29mw-wpgm-hmr9
GHSA-xxjr-mmjv-4gpg  medium         2%    4.17.23  https://github.com/advisories/GHSA-xxjr-mmjv-4gpg
Safe version: 4.18.0
```

The exit code is 1, so you can use the command in a script. To check a whole project:

```
czujka scan D:\code\my-project
```

Czujka registers the folder, scans it and prints the open findings. Exit code 1 means the commit gate does not pass, for any of the five reasons. The printed sentence says which one.

The repository contains a deliberately vulnerable demo project: [demo/sklep-demo](demo/sklep-demo/README.md). Do not run it and do not deploy it.

## Commands

| Command | What it does |
|---|---|
| `czujka daemon [--port N]` | The daemon in the foreground. Autostart uses it. |
| `czujka start` | Starts the daemon in the background. |
| `czujka stop` | Stops the daemon. |
| `czujka status` | State of the daemon, projects, sources and autostart. |
| `czujka open [--print]` | Opens the panel in the browser. `--print` only prints the address. |
| `czujka scan [path] [--confirm-vanished]` | Scans a folder (the current one by default). Exit code 1 when the gate blocks. `--confirm-vanished` confirms that a file named by a `source.vanished` warning is gone for good. |
| `czujka check <ecosystem> <name> [version]` | Checks one package. Exit code 1 for a vulnerable or malicious one. |
| `czujka update [source] [--force] [--no-wait] [--accept-shrink --yes]` | Downloads data now. `--accept-shrink` accepts a drop in the record count of one source (it shows the reason first and runs with `--yes`). |
| `czujka doctor` | Self-check. Exit code 1 on failure. |
| `czujka connect [client\|--all] [--http] [--rules] [--dry-run]` | Connects an agent. |
| `czujka disconnect <client>` | Disconnects an agent. |
| `czujka clients` | MCP agents on this computer. |
| `czujka service install\|uninstall\|status` | Autostart and tray. |
| `czujka mcp` | The stdio bridge for MCP clients. |
| `czujka token rotate` | Replaces the access token. The old one stops working at once, and all panel sessions, tickets and streams end. Open the panel again (`czujka open`). |
| `czujka settings get [key]`, `czujka settings set <key> <value>` | Reads and changes settings with the token. This is the only way to turn off `mcp.requireToken`. |
| `czujka tray` | The tray icon on Windows. The autostart entry starts it. |
| `czujka version` | Program version. |
| `czujka help` | Help. |

Common options: `--json` (machine output), `--no-color`, `--help`. The message language is chosen by `CZUJKA_LANG` (`pl` or `en`), then by the system settings.

Exit codes: 0 fine, 1 blocking findings or an error, 2 usage error, 3 daemon unavailable. Before it sends the token, the CLI checks that the real daemon answers on the port (an HMAC proof). When another program answers, it exits with code 3 and sends it nothing. When the daemon is merely busy, it retries 3 times, 200 ms apart.

## Main settings

You change them in the panel (Settings), with `czujka settings set` or through `PATCH /api/v1/settings`.

| Setting | Default | Meaning |
|---|---|---|
| `feeds.autoUpdate` | on | Off means working offline. The program keeps working on the last data and tells you how old it is. |
| `scan.autoRescan` | on | Rescan projects after the data changes. |
| `scan.watchMinutes` | 5 | How often, in minutes, to check lockfile changes (0 turns it off). |
| `mcp.requireToken` | on | MCP over HTTP requires the token. You can turn it off only with the token in hand: `czujka settings set mcp.requireToken false`. A panel session is refused (`403 settings.token_required`). Turn it off only on a single-user computer. |
| `mcp.maxDetailChars` | 1200 | How many characters of a vulnerability description are passed to the agent. |
| `selfcheck.everyHours` | 24 | Self-check interval, from 1 to 168 hours. |
| `notify.os`, `notify.minPriority` | on, P2 | System notifications. |
| `cache.dir`, `cache.maxMb`, `cache.maxAgeDays` | default folder, 2048 MB, 30 days | Folder, size limit and age limit of downloaded archives. |

Data lives in the user's folder: on Windows `%LOCALAPPDATA%\HEXART\Czujka`, on Linux `~/.local/share/czujka`, on macOS `~/Library/Application Support/Czujka`. `CZUJKA_HOME` changes it.

## Where the data comes from

| Source | What it gives | Licence in short |
|---|---|---|
| OSV.dev, per-ecosystem dumps | Package vulnerabilities and malicious packages | Depends on the record's source: CC0, CC-BY 4.0, Apache-2.0, MIT, BSD, CC-BY-SA 4.0 |
| CISA KEV | Vulnerabilities exploited in attacks | CC0 1.0 |
| FIRST EPSS | Probability that a vulnerability is exploited | Free to use, attribution requested |
| endoflife.date | End of support of runtimes and systems | MIT |
| MITRE CWE | Names of weakness classes | CWE Terms of Use |
| ENISA EUVD (optional) | Mapping of EUVD to CVE | No explicit data licence, ENISA allows reproduction with the source acknowledged |

Czujka deliberately does not download, among others, Chainguard and Wolfi (CC-BY-NC-ND), SUSE and other sources without an explicit licence, or the combined OSV dump. The full table, the notices verbatim and the list of things to confirm with publishers: [docs/ZRODLA-I-LICENCJE.md](docs/ZRODLA-I-LICENCJE.md) (Polish). It is an indicative analysis, not legal advice.

## Security in five points

1. **Loopback only, and proof on both sides.** The server listens on `127.0.0.1`. A foreign `Host` header gets 421, a foreign `Origin` gets 403. Access needs a token (256 bits, a file readable only by its owner) or a panel session. The client checks the server before it sends the token: a program that took the port and does not know the token will not receive it. The data folder is hardened at every start, including a check of who owns the files.
2. **Outbound traffic from one place.** HTTPS only, GET and HEAD only, no body and no cookies, only hosts from the given source's list. Every request is in a log visible in the panel.
3. **Text from the databases and from the repository is data, not instructions.** The agent receives it trimmed, cleaned and wrapped in `<untrusted_advisory_text>` delimiters. Names and paths from the repository pass a shape check or are wrapped in delimiters too. In the panel the text reaches the page through `textContent`, and the CSP forbids inline scripts.
4. **The scanner only reads, and the gate does not stay silent.** It does not run project code, does not call package managers and does not leave the project root. A file it did not read, and an ecosystem without data, close the commit gate. Through MCP an agent can only tighten the gate.
5. **Zero dependencies and no self-update of code.** Data updates, the program does not. The self-check (17 tests) verifies, among other things, the listening address, the HTTP guards, the permissions of the data folder, database integrity, data freshness and the canaries. By default it runs every 24 hours.

Full threat model: [docs/BEZPIECZENSTWO.md](docs/BEZPIECZENSTWO.md) (Polish). Architecture: [docs/ARCHITEKTURA.md](docs/ARCHITEKTURA.md) (Polish).

## Limitations

- Czujka knows only publicly known vulnerabilities. It will not see zero-day vulnerabilities.
- "Clean" means "no entry in the local copy of the databases, of the stated age". It is not proof of safety.
- Sources do not sign their dumps. Authenticity rests on TLS and on cross-checks. A subtly forged entry would pass.
- Matching programs and the system to KEV by vendor name is a heuristic.
- The parsers cover popular formats, not all of them. A known format that Czujka does not read gives a warning and closes the gate. A format whose name Czujka does not know is invisible to it. A lockfile deeper than three levels inside a skipped folder (`vendor/`, `build/` and similar) is not seen either.
- A project with an ecosystem that has no public database (CocoaPods, JSR) keeps its gate closed until a person excludes that ecosystem from the gate in the panel. An agent will not make that decision.
- Czujka does not fix anything itself. It gives the fixed version, and the decision belongs to a person or an agent.
- It is not a SAST tool: it does not look for logic errors in code. It does not scan networks or other people's machines.
- Version 0.1 does not download NVD or the CVE list (the code describes them as optional, with no download channel).
- The agent configurations are based on vendor documentation. There has been no test with live clients yet.
- On Windows the data folder (`%LOCALAPPDATA%\HEXART\Czujka`) gets an access list without inheritance at every start, and the daemon also checks the owner of the key folders and files. The self-check detects access for broad groups, but it does not see an entry for one specific foreign account: only the hardening at the next start removes it.
- Czujka protects against flaws in dependencies, not against malicious code running under the same user account. An agent with shell access under the user's account can read the token file and do everything a person can. The limits on an agent through MCP protect against its mistakes, not against code on the account.
- There have been four security reviews, all internal and all done by AI models. That is not an independent audit. Only their authors checked the fixes of the fourth review with tests. There has been no external review yet.
- Exchange with the Government Hub (repair rules) is a later stage. In version 0.1 Czujka neither sends nor fetches anything from a central point.

## Documentation

All documents except this file are in Polish.

- [docs/MCP.md](docs/MCP.md): the MCP server map, tools, examples, typical flows.
- [docs/KLIENCI.md](docs/KLIENCI.md): MCP clients and manual configuration.
- [docs/ZRODLA-I-LICENCJE.md](docs/ZRODLA-I-LICENCJE.md): data sources and licences.
- [docs/API.md](docs/API.md), [docs/ARCHITEKTURA.md](docs/ARCHITEKTURA.md), [docs/BEZPIECZENSTWO.md](docs/BEZPIECZENSTWO.md).

Security bug reports: `biuro@hexart.pl`, subject "Czujka: bezpieczeństwo".

## Licence

[MIT](LICENSE). You may use, change and redistribute it in any way, also commercially. The only condition: keep the attribution (HEXART Sp. z o.o., Paweł Łaźniak).

Czujka was built pro bono: without a commission, without payment and without any claim to a public contract. It is a prototype. It has not passed an independent security audit.

---

HEXART Sp. z o.o., Aleja Zwycięstwa 96/98, 81-451 Gdynia. Sąd Rejonowy Gdańsk-Północ w Gdańsku, VIII Wydział Gospodarczy KRS, KRS 0000863158, NIP 5882462201, REGON 387221630, kapitał zakładowy 5 000 zł.

Text written with AI assistance.
