# Czujka: klienci MCP i wymagania protokołu

Data researchu: 2026-12-02. Źródła czytane na żywo (WebFetch/WebSearch). Legenda pewności:

- **PEWNE** = przeczytane na oficjalnej stronie producenta/specyfikacji.
- **WTÓRNE** = z wyszukiwarki, blogów, repozytoriów osób trzecich albo wnioskowane z innych oficjalnych stron.
- **NIEZWERYFIKOWANE** = z pamięci, strona nie potwierdziła.

Kontekst: Czujka wystawia lokalny serwer MCP `http://127.0.0.1:47650/mcp` (HTTP) i most `czujka mcp` (stdio).

---

## A. Protokół MCP

### A1. Wersje specyfikacji (PEWNE)

Źródło: https://modelcontextprotocol.io/specification/versioning

| Wersja | Status | Uwagi |
|---|---|---|
| **2026-07-28** | **Current** | Bezstanowa: brak `initialize`, brak sesji, brak GET. Każde żądanie niesie wersję i capabilities w `_meta`. |
| 2025-11-25 | Final | Ostatnia wersja z handshakiem `initialize`, sesją opcjonalną. Większość dzisiejszych klientów mówi jeszcze tym. |
| 2025-06-18 | Final | Wprowadziła nagłówek `MCP-Protocol-Version`. |
| 2025-03-26 | Final | Wprowadziła Streamable HTTP; domyślna wersja, gdy brak nagłówka. |
| 2024-11-05 | Final | Stary transport HTTP+SSE (deprecated od 2025-03-26, w 2026-07-28 formalnie "Deprecated", kandydat do usunięcia). |

Daty 2025-06-18 i 2025-03-26 potwierdzone pośrednio w tekście strony transportów (nagłówek, domyślna 2025-03-26).

**Co negocjować.** Serwer Czujki powinien obsłużyć oba "pokolenia" (dual-era, termin ze specyfikacji):

- *Modern* (2026-07-28 i nowsze): brak handshake; wersja w `_meta["io.modelcontextprotocol/protocolVersion"]` + nagłówek `MCP-Protocol-Version`. Serwer MUSI zaimplementować `server/discover`. Nieobsługiwana wersja: HTTP 400 + JSON-RPC `-32022` `UnsupportedProtocolVersion` z `data.supported` (np. `["2026-07-28","2025-11-25"]`).
- *Legacy* (2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05 przez `initialize`): w `initialize` odpowiedz wersją żądaną przez klienta, jeśli ją znasz; w przeciwnym razie najnowszą legacy (`2025-11-25`). Źródło: https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning (macierz zgodności) i https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle.
- Serwer dual-era wybiera tryb po tym, jak klient otwiera: żądanie z `_meta` modern = tryb bezstanowy; `initialize` = semantyka legacy (PEWNE, ta sama strona versioning).

Wniosek: dziś (grudzień 2026) większość klientów w tabeli B nadal wysyła `initialize` (legacy); część nowych (opencode ma pole `protocol: auto|legacy|2026-07-28`, Qwen Code `versionNegotiation`) już próbuje modern. Serwer tylko-modern zostawiłby legacy klientów z błędem 400 (macierz: Legacy + Modern = fail). **Obsługuj oba.**

### A2. Streamable HTTP, wymagania dla serwera

Źródła: https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http (PEWNE) i https://modelcontextprotocol.io/specification/2025-11-25/basic/transports (PEWNE).

**Wspólne (obie epoki):**

- Jeden endpoint (np. `/mcp`), każda wiadomość klienta = osobny `POST`.
- Klient MUSI wysłać `Accept: application/json, text/event-stream`. Serwer na żądanie (request) odpowiada **albo** `Content-Type: application/json` (jeden obiekt), **albo** `text/event-stream`. Klient MUSI obsłużyć oba. **Zwykły JSON bez SSE jest zgodny ze specyfikacją.**
- Notyfikacja lub response od klienta: serwer zwraca `202 Accepted` bez ciała (albo błąd 4xx).
- `Origin`: serwer MUSI walidować; obecny, ale nieprawidłowy = `403 Forbidden` (ciało opcjonalnie JSON-RPC error bez `id`). Lokalnie serwer POWINIEN bindować tylko `127.0.0.1`, nie `0.0.0.0`. Uwierzytelnianie zalecane (SHOULD).
- Wiele klientów (curl, CLI) nie wysyła `Origin`; brak nagłówka nie powinien być odrzucany. Rekomendacja (WTÓRNE, własny wniosek): dodatkowo sprawdzaj nagłówek `Host` (`127.0.0.1:47650`, `localhost:47650`) przeciw DNS rebinding.

**Epoka legacy (2025-03-26 .. 2025-11-25):**

- Endpoint MUSI wspierać POST i GET. GET: serwer zwraca `text/event-stream` albo **`405 Method Not Allowed`** (dozwolone, "serwer nie oferuje strumienia SSE").
- `MCP-Session-Id`: serwer **MAY** nadać ID w odpowiedzi na `initialize`. Jeśli nie nada, klient nie wysyła nagłówka. **Serwer bez sesji jest zgodny.** `DELETE` z sesją: serwer MAY odpowiedzieć `405`. Nagłówek w specyfikacji 2025-11-25 nazywa się `MCP-Session-Id` (nagłówki HTTP są niewrażliwe na wielkość liter, więc `Mcp-Session-Id` to to samo).
- `MCP-Protocol-Version: <wersja>` na wszystkich kolejnych żądaniach; gdy go brak i serwer nie ma innego sposobu, ma założyć `2025-03-26`; nieprawidłowa/nieobsługiwana wartość = `400`.
- Po `initialize` klient wysyła `notifications/initialized`; serwer odpowiada `202`.

**Epoka modern (2026-07-28), zmiany (PEWNE):**

- Usunięto sesje (`Mcp-Session-Id`) i strumień GET. Serwer 2026-07-28-only na GET lub DELETE odpowiada **`405`**, nagłówek `Mcp-Session-Id` ignoruje (nie wystawia i nie echo), `Last-Event-ID` ignoruje.
- Każdy POST MUSI mieć nagłówki: `MCP-Protocol-Version` (zgodny z `_meta`), `Mcp-Method` (= `method`), a dla `tools/call`, `resources/read`, `prompts/get` także `Mcp-Name` (= `params.name`/`params.uri`; Base64 sentinel `=?base64?...?=` dla nie-ASCII). Niezgodność lub brak = `400` + JSON-RPC `-32020 HeaderMismatch`.
- Nieznana metoda RPC = `404` + JSON-RPC `-32601` (żeby odróżnić od starego serwera HTTP+SSE).
- `x-mcp-header` w `inputSchema` (opcjonalne dla serwera): lustrzane `Mcp-Param-<Nazwa>`; nie oznaczaj parametrów wrażliwych.
- Każdy wynik ma pole `resultType` (`"complete"`); `server/discover`, `tools/list`, `prompts/list`, `resources/list` itd. mają wymagane `ttlMs` i `cacheScope` (`public`/`private`). Dla lokalnej Czujki sensowne `cacheScope: "private"`.
- Serwer-do-klienta (sampling, elicitation, roots) przez `InputRequiredResult` (MRTR), nie przez własne żądania. Zmiany listy przez `subscriptions/listen` (opcjonalnie).
- `ping`, `logging/setLevel` usunięte; Roots, Sampling, Logging oznaczone Deprecated; DCR (RFC 7591) Deprecated na rzecz CIMD.
- Kody błędów: `-32020` HeaderMismatch, `-32021` MissingRequiredClientCapability, `-32022` UnsupportedProtocolVersion; `-32000..-32019` implementacyjne.
- Changelog: https://modelcontextprotocol.io/specification/2026-07-28/changelog

**Czy serwer bezstanowy (bez sesji, bez SSE) jest zgodny?** Tak, w obu epokach: legacy dopuszcza brak `MCP-Session-Id` i `405` na GET; modern jest bezstanowy z definicji. Uwaga praktyczna (WTÓRNE): klient Crush ma flagę `"sessionless": true` dla serwerów bez sesji i autodetekcję tylko dla znanych (GitHub); inne klienty mogą próbować GET po `initialize` i traktować `405` jako "brak strumienia" (zgodne ze spec.) - przetestuj każdy klient z tabeli realnym połączeniem.

**Rekomendowana implementacja serwera Czujki (HTTP):**

1. `POST /mcp`: dispatch po treści: `initialize` => legacy; wiadomość z `_meta.io.modelcontextprotocol/protocolVersion` => modern; `server/discover` => modern.
2. Zawsze `Content-Type: application/json` (bez SSE), notyfikacje `202`.
3. `GET`/`DELETE` => `405` z `Allow: POST`.
4. Walidacja `Origin` (403) + `Host`; bind `127.0.0.1`.
5. Brak `Mcp-Session-Id` w odpowiedziach.
6. Nieznana wersja: modern `400 -32022`; legacy nagłówek z nieznaną wersją `400`.

### A3. Transport stdio (PEWNE)

Źródło: https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio (identycznie w 2025-11-25).

- Klient uruchamia serwer jako podproces. Wiadomości JSON-RPC, jedna na linię (newline-delimited), **bez osadzonych newline**, UTF-8.
- `stdout` wyłącznie poprawne wiadomości MCP; logi tylko na `stderr` (klient może je ignorować i nie traktuje ich jako błędów).
- Zamknięcie: klient zamyka stdin, serwer powinien wyjść przy EOF.
- Modern stdio: klient SHOULD zacząć od `server/discover` jako sondy; każdy inny błąd/timeout = serwer legacy, fallback na `initialize`. Most `czujka mcp` musi więc odpowiadać poprawnie na `server/discover` **i** na `initialize`, a nie milczeć na nieznane metody (błąd `-32601`).
- Most `czujka mcp` może być cienkim proxy stdio => `http://127.0.0.1:47650/mcp` (dopisując/zdejmując nagłówki), albo osobnym procesem; ważne, by stdout był czysty.

### A4. Co poza narzędziami

| Element | Zalecenie | Źródło / pewność |
|---|---|---|
| `instructions` (wynik `initialize` legacy; `server/discover` modern) | Tak. Krótko: kiedy wołać Czujkę. Klienci tną: Codex czyta pierwsze **512 znaków** ("self-contained"), ChatGPT to samo, Claude Code do **4096 znaków**. Pierwsze 512 znaków = pełna reguła. | Codex https://learn.chatgpt.com/docs/extend/mcp?surface=cli ; ChatGPT https://developers.openai.com/api/docs/guides/developer-mode ; Claude Code https://code.claude.com/docs/en/mcp (PEWNE) |
| Adnotacje narzędzi | `title`, `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`. Domyślnie wg schematu 2025-11-25: readOnly=false, destructive=true, idempotent=false, openWorld=true (destructive/idempotent mają sens tylko gdy readOnly=false). **Ustaw jawnie `readOnlyHint:true`** na wszystkim, co tylko czyta: ChatGPT traktuje narzędzia bez tej wskazówki jako zapisujące i pyta o zgodę; Copilot code review **odrzuca** narzędzia bez `readOnlyHint:true`. Adnotacje są "untrusted" dla klientów, więc to tylko hint. | schema.ts 2025-11-25 https://raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/main/schema/2025-11-25/schema.ts ; ChatGPT, Copilot (docs.github.com, niżej) (PEWNE) |
| `outputSchema` + `structuredContent` | Tak dla odpowiedzi maszynowych; przy `structuredContent` dodaj też serializowany JSON w `content[0].text` (SHOULD, kompatybilność). W 2026-07-28 `structuredContent` może być dowolną wartością JSON, `outputSchema` dowolnym JSON Schema 2020-12. | https://modelcontextprotocol.io/specification/2026-07-28/server/tools (PEWNE) |
| `inputSchema` | Obiekt, nigdy `null`; dla braku parametrów `{ "type":"object","additionalProperties":false }`. Domyślnie JSON Schema 2020-12; unikaj `$ref`, `oneOf` i egzotyki (klienci Gemini/Copilot bywają restrykcyjni, WTÓRNE). | tools page (PEWNE) / ostrożność NIEZWERYFIKOWANE |
| Prompts | Obsługa nierówna: Gemini CLI (slash), Zed, Claude Code (slash), Visual Studio tak; Copilot coding agent, code review: nie. Niski priorytet, opcjonalnie. | patrz tabela B |
| Resources | Claude Code (@-mention), Visual Studio (#). Opcjonalnie; wszystko, co ważne, musi być też narzędziem. | patrz tabela B |
| Limity odpowiedzi | Claude Code: ostrzeżenie >10 000 tokenów, **domyślny limit 25 000 tokenów** (`MAX_MCP_OUTPUT_TOKENS`), tekst >50 000 znaków zapisywany do pliku; serwer może podnieść per narzędzie przez `_meta["anthropic/maxResultSizeChars"]` (do 500 000). Qwen: `appResourceMaxBytes` 1 MiB. Pozostałe klienty nie publikują limitów. Trzymaj odpowiedzi < ~20 000 tokenów, paginuj. | https://code.claude.com/docs/en/mcp (PEWNE) |
| Deterministyczna kolejność narzędzi | SHOULD w 2026-07-28 (cache klienta, prompt cache). Sortuj stabilnie. | tools page (PEWNE) |
| Rozmiar listy narzędzi | Mało narzędzi (5-10). Amp: "za dużo narzędzi szkodzi"; Claude Code ma tool search (bez sztywnego limitu). VS Code limit 128, Cursor ~40: NIEZWERYFIKOWANE (strony nie podają). | Amp https://ampcode.com/docs/customize/mcp (PEWNE); limity z pamięci NIEZWERYFIKOWANE |

### A5. Oficjalny rejestr MCP (PEWNE)

Źródło: https://modelcontextprotocol.io/registry/quickstart (status: preview, możliwe resety danych).

- Rejestr przechowuje **tylko metadane** (nie artefakty). Narzędzie: `mcp-publisher` (`init`, `login`, `publish`, `validate`, `status`). API: `https://registry.modelcontextprotocol.io/v0.1/servers?search=...`.
- Auth: GitHub device flow (`mcp-publisher login github`, nazwa musi zaczynać się od `io.github.<user>/`), DNS (własna domena, np. `io.hexart/...`), inne w https://modelcontextprotocol.io/registry/authentication.md.
- `description` max **100 znaków**.
- Serwer pakietowy: wpis `packages` (npm `mcpName` w package.json; PyPI/NuGet linia `mcp-name: <nazwa>` w README; też OCI, MCPB), `transport.type: "stdio"`.
- Serwer zdalny: wpis `remotes` z publicznym URL (rejestr nie weryfikuje własności URL, tylko namespace).
- Czujka jest lokalna (127.0.0.1), więc w rejestrze ma sens wpis **packages** (np. npm/binarka przez MCPB) z `stdio` (`czujka mcp`), nie `remotes`.

Minimalny `server.json` (schemat `2025-12-11`, PEWNE):

```json
{
  "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
  "name": "io.github.hexart/czujka",
  "title": "Czujka",
  "description": "Lokalny stroz zaleznosci: sprawdza pakiety projektu przed instalacja.",
  "repository": { "url": "https://github.com/lazniak/czujka", "source": "git" },
  "version": "0.1.0",
  "packages": [
    {
      "registryType": "npm",
      "identifier": "@hexart/czujka",
      "version": "0.1.0",
      "transport": { "type": "stdio" }
    }
  ]
}
```

(`source:"git"` i URL Gitei to założenie: quickstart pokazuje tylko `"github"`; sprawdź w `mcp-publisher validate`.) Uwaga: namespace `io.github.*` wymaga konta GitHub; HEXART ma Giteę, więc realnie DNS auth (`io.hexart/czujka`) po dodaniu rekordu TXT.

---

## B. Macierz klientów

Konwencje: `NAZWA` = nazwa serwera (`czujka`). Przykłady HTTP używają `http://127.0.0.1:47650/mcp`, przykłady stdio `czujka mcp`. Ścieżki Windows: `%USERPROFILE%` = `C:\Users\<user>`, `%APPDATA%` = `C:\Users\<user>\AppData\Roaming`.

### B0. Tabela zbiorcza

| Klient | Plik konfiguracyjny (globalny / projekt) | Klucz | HTTP | SSE | stdio | CLI dodawania | Plik instrukcji | Pewność |
|---|---|---|---|---|---|---|---|---|
| Claude Code | `~/.claude.json` / `.mcp.json` | `mcpServers` | tak (`type:"http"`) | deprecated | tak | `claude mcp add` | `CLAUDE.md` (czyta też `AGENTS.md`) | PEWNE |
| Claude Desktop | `%APPDATA%\Claude\claude_desktop_config.json` | `mcpServers` | w pliku: nie potwierdzono (Connectors UI) | ? | tak | brak | brak (Projects) | PEWNE (ścieżki), WTÓRNE (HTTP) |
| Codex CLI / IDE / desktop | `~/.codex/config.toml` / `.codex/config.toml` | `[mcp_servers.NAZWA]` | tak | nie | tak | `codex mcp add` | `AGENTS.md` | PEWNE |
| opencode | `opencode.json(c)`; nowe docs: `mcp.servers` | `mcp` | tak (`type:"remote"`) | ? | tak (`type:"local"`) | `opencode mcp add` | `AGENTS.md` | PEWNE/WTÓRNE (rozbieżność schematu) |
| Cursor | `~/.cursor/mcp.json` / `.cursor/mcp.json` | `mcpServers` | tak | tak | tak | brak (deeplink) | `.cursor/rules`, `AGENTS.md` | PEWNE (config), WTÓRNE (rules) |
| VS Code + Copilot | profil `mcp.json` / `.vscode/mcp.json` | `servers` (legacy), `mcpServers` (natywny) | tak | tak | tak | `code --add-mcp` | `.github/copilot-instructions.md`, `AGENTS.md` | PEWNE/WTÓRNE |
| Gemini CLI | `~/.gemini/settings.json` / `.gemini/settings.json` | `mcpServers` | tak (`httpUrl`) | tak (`url`) | tak | `gemini mcp add` | `GEMINI.md` | PEWNE |
| Windsurf (Devin Desktop) | `~/.config/devin/mcp_config.json` / `.devin/mcp_config.json` | `mcpServers` | tak | tak | tak | UI | `AGENTS.md`, `.devin/rules`, `.windsurfrules` | PEWNE (nowe), WTÓRNE (stare) |
| Zed | `settings.json` | `context_servers` | tak (`url`) | ? | tak | UI | `.rules`, `AGENTS.md` | PEWNE/WTÓRNE |
| Cline | `cline_mcp_settings.json` | `mcpServers` | tak (`streamableHttp`) | tak (domyślnie bez `type`!) | tak | UI | `.clinerules`, `AGENTS.md` | PEWNE/WTÓRNE |
| Roo Code | `mcp_settings.json` / `.roo/mcp.json` | `mcpServers` | tak (`streamable-http`) | tak | tak | UI | `.roo/rules`, `AGENTS.md` | PEWNE/WTÓRNE |
| Kilo Code | `~/.config/kilo/kilo.jsonc` / `kilo.jsonc` | `mcp` | tak (`remote`) | fallback | tak (`local`) | UI | `AGENTS.md` | PEWNE (config) |
| Continue | `.continue/mcpServers/*.yaml` | `mcpServers` | tak (`streamable-http`) | tak | tak | brak | `.continue/rules` | PEWNE (config) |
| Goose | `config.yaml` | `extensions` | tak (`streamable_http`) | nie | tak | `goose configure` | `.goosehints` | PEWNE/WTÓRNE |
| JetBrains AI Assistant | UI (Settings > Tools > AI Assistant > MCP) | `mcpServers` | tak | tak | tak | brak | `.junie/guidelines.md`? | PEWNE (config) |
| Junie | `.junie/mcp/mcp.json` | `mcpServers` | ? | ? | ? | brak | `AGENTS.md`/`.junie/guidelines.md` | NIEZWERYFIKOWANE |
| Kiro (IDE + CLI) | `~/.kiro/settings/mcp.json` / `.kiro/settings/mcp.json` | `mcpServers` | tak (`url`) | ? | tak | `kiro-cli mcp add` | `.kiro/steering/*.md` | PEWNE |
| Amazon Q Developer CLI | `~/.aws/amazonq/mcp.json` | `mcpServers` | ? | ? | tak | `q mcp add` | `.amazonq/rules` | WTÓRNE (zastąpiony Kiro CLI) |
| Amp | `~/.config/amp/settings.json` / `.amp/settings.json` | `amp.mcpServers` | tak (`url`) | tak | tak | `amp mcp add` | `AGENTS.md` | PEWNE |
| Qwen Code | `~/.qwen/settings.json` / `.qwen/settings.json` | `mcpServers` | tak (`httpUrl`) | tak (`url`) | tak | `qwen mcp add` | `QWEN.md` | PEWNE/NIEZWER. |
| Crush | `crushrc` (nowe), JSON `mcp` (deprecated) | `mcp` | tak | tak | tak | `mcp add` w crushrc | `AGENTS.md`, `CRUSH.md` | PEWNE |
| Warp | `~/.warp/.mcp.json` / `.warp/.mcp.json` | `mcpServers` | tak | tak | tak | UI | `AGENTS.md`/`WARP.md`? | PEWNE (config) |
| LM Studio | `mcp.json` (Install > Edit mcp.json) | `mcpServers` | tak (`url`) | ? | tak | brak (deeplink) | brak | PEWNE/WTÓRNE |
| Aider | brak natywnego MCP | - | - | - | - | - | `CONVENTIONS.md` | WTÓRNE |
| Visual Studio 2022/2026 | `%USERPROFILE%\.mcp.json` / `<SOLUTIONDIR>\.mcp.json` | `servers` | tak (`url`) | tak | tak | UI | `.github/copilot-instructions.md` | PEWNE |
| Copilot CLI | `~/.copilot/mcp-config.json` / `.mcp.json` | `mcpServers` | tak | deprecated | tak (`local`) | `copilot mcp add` | `AGENTS.md`, `.github/copilot-instructions.md` | PEWNE (config) |
| Copilot coding agent (chmura) | ustawienia repo na GitHubie | `mcpServers` | nie dla lokalnego | - | - | brak | `.github/copilot-instructions.md` | PEWNE (ograniczenia) |
| Antigravity | `~/.gemini/config/mcp_config.json` / `.agents/mcp_config.json` | `mcpServers` | tak (`serverUrl`/`url`) | **nie** | tak | UI `/mcp` | brak potwierdzenia | PEWNE |
| ChatGPT (web/desktop) | UI (plugin/connector) | - | tak, zdalny | tak | nie | brak | brak | PEWNE (częściowo) |

Szczegóły niżej.

---

### B1. Claude Code (Anthropic)

- **Pliki (PEWNE):** zakres *local* (domyślny) i *user* w `~/.claude.json` (local pod `projects["<ścieżka>"].mcpServers`); zakres *project* w `.mcp.json` w korzeniu repo (do VCS). Windows: `%USERPROFILE%\.claude.json` (WTÓRNE: strona nie podaje ścieżek Windows). Klucz: `mcpServers`.
- **Transporty:** HTTP (zalecany), SSE (deprecated; od v2.1.265 próbuje HTTP, fallback SSE), `ws` (tylko JSON), stdio. `type` dla `url` jest wymagany (`http`; alias `streamable-http`); wpis bez `type` to stdio.
- **CLI:** `claude mcp add --transport http NAZWA URL [--header "K: V"]`, `claude mcp add --transport stdio NAZWA [--env K=V] -- CMD ARGS`, `claude mcp add-json NAZWA '{...}'`, `--scope project|user|local`. `claude mcp login/logout` dla OAuth.
- **Limity:** domyślny limit wyniku 25 000 tokenów (`MAX_MCP_OUTPUT_TOKENS`); opisy narzędzi i `instructions` ucinane do **4096 znaków** (tool search: 16 384); brak sztywnego limitu liczby narzędzi (tool search domyślnie włączone, ładuje tylko nazwy i instrukcje serwera); timeouty `MCP_TIMEOUT`, `MCP_TOOL_TIMEOUT`. Nazwy narzędzi dla modelu: `mcp__<serwer>__<narzędzie>`.
- **Prompts/resources:** tak (prompts jako slash, resources jako @), `list_changed` obsługiwane.
- **Instrukcje:** `CLAUDE.md` (`./CLAUDE.md`, `./.claude/CLAUDE.md`, `~/.claude/CLAUDE.md`), czyta też `AGENTS.md`; `.claude/rules/`.
- **Skills:** `~/.claude/skills/<nazwa>/SKILL.md` (osobiste), `.claude/skills/<nazwa>/SKILL.md` (projekt), plugin `skills/`. Frontmatter: `name`, `description` (+`when_to_use`, razem ucinane do **1536 znaków**), `allowed-tools` (można wskazać `mcp__czujka__...`), `disable-model-invocation`, `paths` i inne. SKILL.md < 500 linii.
- **Hooki:** `hooks` w `~/.claude/settings.json`, `.claude/settings.json`, `.claude/settings.local.json`. Matcher `PostToolUse`: `Edit|Write`, MCP jako `mcp__czujka__.*`. Typy: `command` (stdin JSON z `tool_name`, `tool_input`; exit 2 = pokaż stderr Claude'owi), **`mcp_tool`** (`{"type":"mcp_tool","server":"czujka","tool":"...","input":{"file_path":"${tool_input.file_path}"}}`), `http`. Hook `PostToolUse` na `Edit|Write` do `package.json`/lockfile wołający Czujkę przez `mcp_tool` jest naturalnym "automatycznym strażnikiem".
- **Źródła:** https://code.claude.com/docs/en/mcp, https://code.claude.com/docs/en/skills, https://code.claude.com/docs/en/hooks, https://code.claude.com/docs/en/memory

```bash
claude mcp add --transport http czujka http://127.0.0.1:47650/mcp --scope user
claude mcp add --transport stdio czujka --scope user -- czujka mcp
```
```json
{ "mcpServers": { "czujka": { "type": "http", "url": "http://127.0.0.1:47650/mcp" } } }
{ "mcpServers": { "czujka": { "command": "czujka", "args": ["mcp"] } } }
```
Uwaga Windows: stdio przez `npx` wymaga opakowania `cmd /c` (WTÓRNE, strona nie zawiera noty); `czujka.exe` bezpośrednio działa bez opakowania.

### B2. Claude Desktop

- **Plik (PEWNE):** macOS `~/Library/Application Support/Claude/claude_desktop_config.json`; Windows `%APPDATA%\Claude\claude_desktop_config.json`; Linux `~/.config/Claude/claude_desktop_config.json`. Klucz `mcpServers`. Przycisk Settings > Developer > Edit Config. Wymaga pełnego restartu aplikacji. Logi: `%APPDATA%\Claude\logs\mcp*.log`.
- Strona dokumentuje w pliku tylko serwery stdio (`command`/`args`/`env`). Zdalne serwery HTTP dodaje się przez Connectors w UI (WTÓRNE, wymagają publicznego HTTPS; nie ma wsparcia dla `http://127.0.0.1` w pliku: NIEZWERYFIKOWANE). **Rekomendacja: most stdio `czujka mcp`.** Na Windows `npx` bywa problematyczny (`APPDATA` w `env`), `czujka.exe` bezpośrednio nie.
- Rozszerzenia `.mcpb` (Desktop Extensions): NIEZWERYFIKOWANE w tej sesji; sensowny kanał dystrybucji po stabilizacji.
- Źródło: https://modelcontextprotocol.io/docs/develop/connect-local-servers

```json
{ "mcpServers": { "czujka": { "command": "czujka", "args": ["mcp"] } } }
```

### B3. OpenAI Codex (CLI, rozszerzenie IDE, aplikacja desktop)

- **Pliki (PEWNE):** `~/.codex/config.toml` (lub `CODEX_HOME`), projekt `.codex/config.toml` (tylko zaufane projekty). CLI, rozszerzenie IDE i aplikacja ChatGPT desktop **współdzielą** konfigurację MCP. Tablica TOML `[mcp_servers.NAZWA]`.
- Klucze stdio: `command`, `args`, `env`, `env_vars`, `cwd`. HTTP (streamable): `url`, `bearer_token_env_var`, `http_headers`, `env_http_headers`, `auth` (`oauth` domyślnie, `chatgpt`), `http_headers_helper`. Timeouty: `startup_timeout_sec` (10), `tool_timeout_sec` (60). Filtry: `enabled_tools`, `disabled_tools`.
- **Uwaga:** domyślne `auth = oauth`: dla lokalnego serwera bez OAuth sprawdź, czy klient nie próbuje discovery OAuth (przetestować; NIEZWERYFIKOWANE).
- **CLI:** `codex mcp add NAZWA [--env K=V] -- CMD ARGS` (dla stdio). Dla HTTP w dokumentacji tylko edycja TOML (`--url` NIEZWERYFIKOWANE).
- **Limity:** `instructions` serwera czytane przy inicjalizacji, pierwsze **512 znaków** powinny być samowystarczalne.
- **Instrukcje:** `AGENTS.md`: globalny `~/.codex/AGENTS.md` (lub `AGENTS.override.md`), potem od korzenia projektu w dół; łączny limit `project_doc_max_bytes` = **32 KiB**.
- Skills/hooki: NIEZWERYFIKOWANE w tej sesji.
- **Źródła:** https://learn.chatgpt.com/docs/extend/mcp?surface=cli (przekierowanie z developers.openai.com/codex/mcp), https://learn.chatgpt.com/docs/agent-configuration/agents-md

```toml
[mcp_servers.czujka]
url = "http://127.0.0.1:47650/mcp"

[mcp_servers.czujka_stdio]
command = "czujka"
args = ["mcp"]
```
```bash
codex mcp add czujka -- czujka mcp
```

### B4. opencode (sst/opencode)

- **Uwaga o rozbieżności (PEWNE co do strony, ryzyko co do wersji):** bieżąca strona https://opencode.ai/docs/mcp-servers/ opisuje schemat `mcp.servers.<nazwa>` z `type: "local"|"remote"`, `command` (tablica), `environment`, `url`, `headers`, `oauth`, `disabled` (nie `enabled`), `timeout`, `protocol` (`auto`/`legacy`/`2026-07-28`), `codemode`, `pool`. Starszy/forkowy schemat (Kilo Code, zbudowany na opencode) to płaski `mcp.<nazwa>` z `enabled`. Wygeneruj wpis przez `opencode mcp add`, nie ręcznie, albo wykryj wersję.
- **Plik:** `opencode.jsonc` w projekcie (`opencode mcp add` pisze do projektu, `--global` do globalnego); ścieżki globalne (`~/.config/opencode/opencode.json`, Windows `%USERPROFILE%\.config\opencode\`) NIEZWERYFIKOWANE (strona ich nie podaje).
- **CLI (PEWNE):** `opencode mcp add NAZWA --url URL [--header 'K=V']`, `opencode mcp add NAZWA -- CMD ARGS`, `--env`, `--global`, `opencode mcp list`, `opencode mcp auth`.
- **Limity:** brak liczbowych; ostrzeżenie o zużyciu kontekstu przez narzędzia. `protocol: "legacy"` skraca sondowanie dla starszych serwerów lokalnych.
- Instrukcje: `AGENTS.md` (NIEZWERYFIKOWANE w tej sesji; strona MCP nie wspomina).

```jsonc
{ "mcp": { "servers": { "czujka": { "type": "remote", "url": "http://127.0.0.1:47650/mcp" } } } }
{ "mcp": { "servers": { "czujka": { "type": "local", "command": ["czujka", "mcp"] } } } }
```

### B5. Cursor

- **Pliki (PEWNE, ale patrz uwaga):** projekt `.cursor/mcp.json`, globalnie `~/.cursor/mcp.json` (Windows: `%USERPROFILE%\.cursor\mcp.json`, WTÓRNE: wnioskowane). Klucz `mcpServers`. Stdio: `type`, `command` (wymagane), `args`, `env`, `envFile`. Zdalny: `url`, `headers`; statyczny OAuth przez `auth`. Interpolacja: `${env:NAME}`, `${userHome}`, `${workspaceFolder}`, `${pathSeparator}`.
- Transporty: stdio, SSE, Streamable HTTP.
- **Uwaga o źródle:** `cursor.com/docs/context/mcp` i `cursor.com/docs/mcp` przekierowują (308) na `docs.grok.com/build/agents-window/mcp` ("Grok Build"), a treść wymienia `.cursor/mcp.json` i `cursor-agent`. Traktuj zawartość jako opis MCP Cursora, ale adres docelowy jest nietypowy. Strona nie podaje limitu liczby narzędzi ani plików reguł. Limit ~40 narzędzi i `.cursor/rules` (`.mdc`), `AGENTS.md`: NIEZWERYFIKOWANE (pamięć).
- Cloud Agents nie czytają globalnego pliku i nie sięgną do localhosta.
- **Źródło:** https://docs.grok.com/build/agents-window/mcp (z cursor.com/docs/mcp)

```json
{ "mcpServers": { "czujka": { "url": "http://127.0.0.1:47650/mcp" } } }
{ "mcpServers": { "czujka": { "command": "czujka", "args": ["mcp"] } } }
```

### B6. VS Code + GitHub Copilot (tryb agenta)

- **Pliki (PEWNE):** `.vscode/mcp.json` (projekt), `mcp.json` w profilu użytkownika (komenda "MCP: Open User Configuration"; ścieżki OS nie podane). Format edytora: `servers` (+ `inputs`, `sandbox`); `type: "stdio"|"http"|"sse"`. Nowy "natywny Copilot": `~/.copilot/mcp-config.json` i `.mcp.json` w korzeniu (klucz `mcpServers`); strona mówi, że format `servers` dotyczy "deprecated Local harness, usuwany w lutym 2027". Czyli **generuj oba formaty** albo `.mcp.json` (wspólny z Claude Code).
- **CLI (PEWNE):** `code --add-mcp '{"name":"czujka","type":"http","url":"http://127.0.0.1:47650/mcp"}'` (zapis do profilu użytkownika, format `servers`).
- Zmienne: `${workspaceFolder}`, `${input:id}`, `${env:NAME}`; adresy `unix://` i `pipe://` akceptowane.
- Limit 128 narzędzi na żądanie: NIEZWERYFIKOWANE. Prompts i zasoby: tak w VS Code (WTÓRNE), enterprise policy może blokować serwery spoza listy.
- Instrukcje: `.github/copilot-instructions.md`, `AGENTS.md`, `.instructions.md` (NIEZWERYFIKOWANE; strony MCP ich nie wymieniają).
- **Źródła:** https://code.visualstudio.com/docs/agents/reference/mcp-configuration, https://code.visualstudio.com/docs/copilot/customization/mcp-servers

```json
{ "servers": { "czujka": { "type": "http", "url": "http://127.0.0.1:47650/mcp" } } }
{ "servers": { "czujka": { "type": "stdio", "command": "czujka", "args": ["mcp"] } } }
```

### B7. Gemini CLI (Google)

- **Pliki (PEWNE):** `~/.gemini/settings.json` (użytkownik), `.gemini/settings.json` (projekt). Windows: `%USERPROFILE%\.gemini\settings.json` (WTÓRNE). Klucz `mcpServers`. **Brak pola `type`**: transport wynika z pola: `command` (stdio), `url` (**SSE**), `httpUrl` (**Streamable HTTP**). To najczęstsza pułapka: dla Streamable HTTP używaj `httpUrl`, nie `url`.
- Pola: `args`, `env`, `cwd`, `headers`, `timeout` (domyślnie 600 000 ms), `trust`, `includeTools`, `excludeTools`, `oauth`.
- **CLI:** `gemini mcp add [-s scope] [-t stdio|sse|http] [-e K=V] [-H header] NAZWA CMD_LUB_URL [args...]`, np. `gemini mcp add --transport http czujka http://127.0.0.1:47650/mcp`.
- **Limity nazw:** niedozwolone znaki zamieniane na `_`; nazwy narzędzi **>63 znaki** skracane w środku (`...`); FQN `mcp_{serwer}_{narzędzie}`; **nazwa serwera nie powinna zawierać podkreślnika** (parser polityk dzieli po pierwszym `_` po `mcp_`). `czujka` jest OK.
- Prompts MCP jako slash-komendy (`prompts/get`).
- **Instrukcje:** `GEMINI.md` (`~/.gemini/GEMINI.md`, wyszukiwanie w workspace i JIT); dodatkowe pliki przez `context.fileName: ["AGENTS.md","GEMINI.md"]`.
- **Źródła:** https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/mcp-server.md, https://geminicli.com/docs/cli/gemini-md/

```json
{ "mcpServers": { "czujka": { "httpUrl": "http://127.0.0.1:47650/mcp" } } }
{ "mcpServers": { "czujka": { "command": "czujka", "args": ["mcp"] } } }
```

### B8. Windsurf (obecnie Devin Desktop, Cognition)

- **Uwaga:** `docs.windsurf.com/windsurf/cascade/mcp` przekierowuje na `docs.devin.ai/desktop/cascade/mcp`. Nowe pliki (PEWNE): projekt `.devin/mcp_config.json`, lokalny override `.devin/mcp_config.local.json`, użytkownik `~/.config/devin/mcp_config.json`, Windows `%APPDATA%\devin\mcp_config.json` (ze strony Devin CLI). Klucz `mcpServers`. Stdio: `command`, `args`, `env`, `disabled`. Zdalny: `url`, `transport` (`"http"` domyślnie / `"sse"`), `headers`, `oauth*`, `disabledTools`.
- **Stara ścieżka Windsurf** `~/.codeium/windsurf/mcp_config.json` z kluczem `serverUrl`: NIEZWERYFIKOWANE (nowa strona jej nie wymienia). Limit 100 narzędzi: NIEZWERYFIKOWANE (nie ma na nowej stronie).
- Instrukcje (PEWNE): `AGENTS.md`, `AGENTS.local.md`, `.devin/rules/*.md`, `.devin/global_rules.md`; legacy importowane: `.windsurf/rules/*.md`, `.windsurfrules`.
- Transporty: stdio, Streamable HTTP, SSE + OAuth. Admin: rejestr/allowlista MCP w ustawieniach zespołu.
- **Źródła:** https://docs.devin.ai/desktop/cascade/mcp, https://docs.devin.ai/cli/extensibility/mcp/configuration.md

```json
{ "mcpServers": { "czujka": { "url": "http://127.0.0.1:47650/mcp", "transport": "http" } } }
{ "mcpServers": { "czujka": { "command": "czujka", "args": ["mcp"] } } }
```

### B9. Zed

- **Plik:** `settings.json` (otwierany akcją `zed: open settings file`; ścieżki: Linux/macOS `~/.config/zed/settings.json`, Windows `%APPDATA%\Zed\settings.json`: WTÓRNE/NIEZWERYFIKOWANE, strona ich nie podaje), projekt `.zed/settings.json`. Klucz **`context_servers`**.
- PEWNE: lokalny `{command,args,env}`, zdalny `{url, headers}`; OAuth, gdy brak nagłówka `Authorization` i serwer żąda (prompt w Zed). Wspiera narzędzia i **prompts**, `list_changed`; **nie** wspiera discovery, sampling, elicitation.
- Uprawnienia: `agent.tool_permissions` (klucz `mcp:<serwer>:<narzędzie>`).
- Instrukcje: `.rules`, `AGENTS.md`, `CLAUDE.md`: NIEZWERYFIKOWANE (strona MCP nie wspomina).
- **Źródło:** https://zed.dev/docs/ai/mcp

```json
{ "context_servers": { "czujka": { "url": "http://127.0.0.1:47650/mcp" } } }
{ "context_servers": { "czujka": { "command": "czujka", "args": ["mcp"], "env": {} } } }
```

### B10. Cline

- **Plik (PEWNE dla CLI i UI):** `cline_mcp_settings.json`; Cline CLI: `~/.cline/data/settings/cline_mcp_settings.json` (nadpisanie `CLINE_MCP_SETTINGS_PATH`); rozszerzenie VS Code: Configure > "Configure MCP Servers". Ścieżka VS Code (WTÓRNE, kilka zgodnych źródeł): Windows `%APPDATA%\Code\User\globalStorage\saoudrizwan.claude-dev\settings\cline_mcp_settings.json`, Linux `~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json`.
- Klucz `mcpServers`. Zdalny: **`"type": "streamableHttp"`** (camelCase) + `url` + `headers`; **brak `type` = domyślnie `sse`** (PEWNE). Pola: `disabled`, `autoApprove` (lista narzędzi).
- Instrukcje `.clinerules`, `AGENTS.md`: NIEZWERYFIKOWANE.
- **Źródło:** https://docs.cline.bot/mcp/configuring-mcp-servers

```json
{ "mcpServers": { "czujka": { "type": "streamableHttp", "url": "http://127.0.0.1:47650/mcp", "disabled": false, "autoApprove": [] } } }
{ "mcpServers": { "czujka": { "command": "czujka", "args": ["mcp"] } } }
```

### B11. Roo Code

- **Pliki (PEWNE):** globalny `mcp_settings.json` (przycisk "Edit Global MCP"; ścieżka: katalog globalStorage rozszerzenia, NIEZWERYFIKOWANE), projekt `.roo/mcp.json` (wygrywa przy zbieżnej nazwie). Klucz `mcpServers`.
- Stdio: `command`, `args`, `env`, `cwd`, `watchPaths`, `type` domyślnie `stdio`. Zdalny: **`type` WYMAGANE** (`"streamable-http"` lub `"sse"`), brak = natychmiastowy błąd. `alwaysAllow`, `disabled`, `disabledTools`, `timeout` (s, 1-3600, domyślnie 60).
- Status projektu (czy Roo Code jest jeszcze rozwijany): strona nie mówi; NIEZWERYFIKOWANE. Dokumentacja jest pod `roocodeinc.github.io/Roo-Code` (przekierowanie z docs.roocode.com).
- **Źródło:** https://roocodeinc.github.io/Roo-Code/features/mcp/using-mcp-in-roo

```json
{ "mcpServers": { "czujka": { "type": "streamable-http", "url": "http://127.0.0.1:47650/mcp" } } }
{ "mcpServers": { "czujka": { "command": "czujka", "args": ["mcp"] } } }
```

### B12. Kilo Code

- **Pliki (PEWNE):** globalnie `~/.config/kilo/kilo.jsonc` (lub `kilo.json`), projekt `kilo.jsonc`/`kilo.json` w korzeniu albo `.kilo/kilo.jsonc`; projekt ma pierwszeństwo. Klucz **`mcp`** (płaski, bez `servers`). `type: "local"` (stdio, `command` jako tablica, `environment`) lub `"remote"` (`url`, `headers`); `enabled`, `timeout` (ms; 10 s lokalny, 15 s zdalny), `oauth:false`. Remote: próbuje Streamable HTTP, fallback SSE. Uprawnienia `{serwer}_{narzędzie}` z wildcardem.
- Starszy `mcp_settings.json`/`.kilocode/mcp.json`: strona ich nie wymienia (NIEZWERYFIKOWANE czy nadal czytane).
- **Źródło:** https://kilo.ai/docs/automate/mcp/using-in-kilo-code

```jsonc
{ "mcp": { "czujka": { "type": "remote", "url": "http://127.0.0.1:47650/mcp", "enabled": true } } }
{ "mcp": { "czujka": { "type": "local", "command": ["czujka", "mcp"], "enabled": true } } }
```

### B13. Continue

- **Pliki (PEWNE):** `.continue/mcpServers/*.yaml` w workspace (nazwa katalogu w liczbie mnogiej), albo blok `mcpServers:` w configu; można wrzucić plik JSON w formacie Claude Desktop/Cursor/Cline do `.continue/mcpServers/`. **MCP tylko w trybie agenta.** `type`: `stdio`, `sse`, `streamable-http`. Sekrety `${{ secrets.NAME }}`.
- Reguły `.continue/rules`: NIEZWERYFIKOWANE (strona nie mówi).
- **Źródło:** https://docs.continue.dev/customize/deep-dives/mcp

```yaml
name: Czujka
version: 0.0.1
schema: v1
mcpServers:
  - name: czujka
    type: streamable-http
    url: http://127.0.0.1:47650/mcp
```
```yaml
mcpServers:
  - name: czujka
    type: stdio
    command: czujka
    args: [mcp]
```

### B14. Goose (Block, obecnie aaif-goose)

- **Plik:** `config.yaml`: `~/.config/goose/config.yaml` (macOS/Linux, PEWNE); Windows `%APPDATA%\Block\goose\config\config.yaml` (WTÓRNE). Klucz `extensions:` (mapa). Stdio: `type: stdio`, `cmd`, `args`, `envs`, `enabled`, `timeout` (s). HTTP: **`type: streamable_http`**, **`uri`** (WTÓRNE: jeden przewodnik używa `url`; dokumentacja `uri`), `enabled`, `timeout`, OAuth (`client_id`, `client_secret_key`, `scopes`); `headers` wg wtórnych źródeł. **SSE nie wspierane.** Wartości `cmd` w deeplinkach ograniczone do `jbang`, `npx`, `uvx`, `goosed`, `docker` (dotyczy deeplinków).
- **CLI:** `goose configure`; jednorazowo `goose session --with-extension "czujka mcp"`, `goose session --with-streamable-http-extension "http://127.0.0.1:47650/mcp"`.
- Hints: `.goosehints`, `AGENTS.md`: NIEZWERYFIKOWANE.
- **Źródło:** https://goose-docs.ai/docs/getting-started/using-extensions

```yaml
extensions:
  czujka:
    name: Czujka
    type: streamable_http
    uri: http://127.0.0.1:47650/mcp
    enabled: true
    timeout: 300
  czujka-stdio:
    name: Czujka (stdio)
    type: stdio
    cmd: czujka
    args: [mcp]
    enabled: true
    timeout: 300
```

### B15. JetBrains AI Assistant

- **Konfiguracja (PEWNE):** Settings | Tools | AI Assistant | Model Context Protocol (MCP) > Add > dialog JSON. Format `{"mcpServers":{"NAZWA":{"command":"...","args":[...]}}}` lub `{"mcpServers":{"NAZWA":{"url":"..."}}}`. Poziom: globalny lub projekt (kolumna Level). Przycisk **Import from Claude** (importuje serwery Claude Desktop). Transporty: stdio, **Streamable HTTP** (lokalny lub zdalny), SSE (legacy). Admin może zablokować dodawanie. Pole `env` nie występuje w szablonach dokumentacji.
- **Junie** (agent JetBrains) i jego pliki `.junie/mcp/mcp.json`: strona Junie nie została pobrana (przekierowanie na junie.jetbrains.com/docs, pusta). NIEZWERYFIKOWANE. Instrukcje Junie (`.junie/guidelines.md`, `AGENTS.md`): NIEZWERYFIKOWANE.
- **Źródło:** https://www.jetbrains.com/help/ai-assistant/mcp.html

```json
{ "mcpServers": { "czujka": { "url": "http://127.0.0.1:47650/mcp" } } }
{ "mcpServers": { "czujka": { "command": "czujka", "args": ["mcp"] } } }
```

### B16. Kiro (AWS): IDE i CLI; Amazon Q Developer CLI

- **Kiro (PEWNE):** `~/.kiro/settings/mcp.json` (użytkownik; **IDE i CLI czytają ten sam**), `.kiro/settings/mcp.json` (workspace, wygrywa). Klucz `mcpServers`. Stdio: `command`, `args`, `env` (`${VAR}`), zdalny: `url` (HTTPS lub HTTP dla localhost), `headers`, `oauth`, `oauthScopes`. Wspólne: `disabled`, `autoApprove` (`"*"` = wszystko), `disabledTools`, `timeout` (tylko CLI, ms). Kiro CLI >= 3.5.0: `kiro-cli mcp add --name NAZWA --url URL --oauth-client-id ID`. Strona nie podaje liczb limitów.
- **Instrukcje:** steering `.kiro/steering/*.md` (osobna strona, NIEZWERYFIKOWANE szczegóły); hooki Kiro: osobna strona.
- **Amazon Q Developer CLI (WTÓRNE):** zastąpiony przez Kiro CLI (v1.20.0, 2025-11-17, komendy `q` => `kiro-cli`); stare `~/.aws/amazonq/mcp.json` i `.amazonq/mcp.json` są kopiowane do `~/.kiro/settings/mcp.json` przy migracji. Traktuj Q CLI jako legacy; wspieraj Kiro.
- **Źródła:** https://kiro.dev/docs/mcp/configuration/ (PEWNE), wyszukiwanie: https://kiro.dev/docs/cli/migrating-from-q/ (WTÓRNE)

```json
{ "mcpServers": { "czujka": { "url": "http://127.0.0.1:47650/mcp" } } }
{ "mcpServers": { "czujka": { "command": "czujka", "args": ["mcp"] } } }
```

### B17. Amp (Sourcegraph)

- **Pliki (PEWNE):** użytkownik `~/.config/amp/settings.json` (Windows/macOS nie podane), workspace `.amp/settings.json`, flaga `--mcp-config`. Klucz **`amp.mcpServers`** (z prefiksem). Lokalny `{command,args,env}`, zdalny `{url, headers}` (`${VAR}`).
- Serwery z `.amp/settings.json` wymagają zatwierdzenia: `amp mcp approve NAZWA`; `amp mcp doctor`. Priorytet: `--mcp-config` > workspace > user > skills.
- **CLI:** `amp mcp add NAZWA -- CMD ARGS`, `amp mcp add NAZWA URL`.
- Limity: brak liczbowych; zalecenie, by nie mnożyć narzędzi i pakować serwery w skills. Skills i `AGENTS.md`: Amp je ma (strony docs/customize/skills, agents-md), szczegóły NIEZWERYFIKOWANE.
- Orby (chmura) nie widzą lokalnego `settings.json` ani localhosta.
- **Źródło:** https://ampcode.com/docs/customize/mcp

```json
{ "amp.mcpServers": { "czujka": { "url": "http://127.0.0.1:47650/mcp" } } }
{ "amp.mcpServers": { "czujka": { "command": "czujka", "args": ["mcp"] } } }
```

### B18. Qwen Code

- **Pliki (PEWNE):** `~/.qwen/settings.json`, `.qwen/settings.json`. Klucz `mcpServers`. Pola jak Gemini CLI: `command`/`args`/`env`/`cwd`, `url` (SSE), **`httpUrl`** (Streamable HTTP), `headers`, `timeout` (600 000 ms), `trust`, `includeTools`, `excludeTools`, `discoveryTimeoutMs` (stdio 30 s, zdalny 5 s), **`versionNegotiation`** (pole związane z negocjacją wersji), `appResourceMaxBytes` (1 MiB).
- **CLI:** `qwen mcp add [-s user|project] [-t stdio|sse|http] NAZWA CMD_LUB_URL`.
- Plik kontekstu `QWEN.md`/`AGENTS.md`: NIEZWERYFIKOWANE (strona nie mówi).
- **Źródło:** https://qwenlm.github.io/qwen-code-docs/en/users/features/mcp/

```json
{ "mcpServers": { "czujka": { "httpUrl": "http://127.0.0.1:47650/mcp" } } }
{ "mcpServers": { "czujka": { "command": "czujka", "args": ["mcp"] } } }
```

### B19. Crush (Charm)

- **Konfiguracja (PEWNE, z README):** nowy format `crushrc` (plik jak Bash): Unix `./.crushrc`, `./crushrc`, `~/.config/crush/crushrc`; Windows `.\.crushrc`, `.\crushrc`, `%USERPROFILE%\.config\crush\crushrc`. JSON pod kluczem `mcp` jest **deprecated, ale działa** (nazwy plików JSON `crush.json`/`.crush.json`: NIEZWERYFIKOWANE). Typy `stdio`, `http`, `sse`; OAuth `"oauth": true` (HTTP/SSE). **`"sessionless": true`**: oznaczenie serwera bez sesji (autodetekcja tylko GitHub i `api.githubcopilot.com`); dla Czujki użytkownik może potrzebować tej flagi (do sprawdzenia testem). `crushrc` wykonuje się w pełnym shellu, `$(...)` w JSON przy ładowaniu: nie wstawiaj niezaufanych wartości.
- **Instrukcje:** `AGENTS.md` (domyślnie plik kontekstu projektu), `CRUSH.md` (`~/.config/crush/CRUSH.md`), `~/.config/AGENTS.md`. **Skills:** katalog z `SKILL.md` (standard Agent Skills): `~/.config/crush/skills/`, `~/.config/agents/skills/`, `~/.agents/skills/`, **`~/.claude/skills/`** (czyta skills Claude Code), projekt `.crush/skills`, `.agents/skills`, `.claude/skills`, `.cursor/skills`.
- **Źródło:** https://github.com/charmbracelet/crush

```bash
mcp add czujka --type http --url http://127.0.0.1:47650/mcp
mcp add czujka-stdio --command czujka --args mcp
```
```json
{ "mcp": { "czujka": { "type": "http", "url": "http://127.0.0.1:47650/mcp" } } }
```

### B20. Warp

- **Pliki (PEWNE):** Warp global `~/.warp/.mcp.json`, projekt `.warp/.mcp.json`; Warp wykrywa też pliki innych narzędzi: Claude Code (`~/.claude.json`, `.mcp.json`), Codex (`~/.codex/config.toml`, `.codex/config.toml`), `~/.agents/.mcp.json`, `.agents/.mcp.json`. **Wpis w `.mcp.json` (wspólny z Claude Code) trafi więc do Warpa**; auto-spawn z plików innych dostawców tylko po włączeniu opcji. Serwery projektowe nie startują automatycznie.
- Format `mcpServers`: `command`, `args` (wymagane), `env`, `working_directory`; zdalne `url`, `headers`. Transporty: komenda (CLI), Streamable HTTP i SSE. UI: Settings > Agents > MCP servers > + Add (wklejka JSON).
- Instrukcje `AGENTS.md`/`WARP.md`: NIEZWERYFIKOWANE (strona MCP nie wspomina).
- **Źródło:** https://docs.warp.dev/agent-platform/capabilities/mcp

```json
{ "mcpServers": { "czujka": { "url": "http://127.0.0.1:47650/mcp" } } }
{ "mcpServers": { "czujka": { "command": "czujka", "args": ["mcp"] } } }
```

### B21. LM Studio

- **Plik (częściowo PEWNE):** `mcp.json` (Program > Install > Edit mcp.json); klucz `mcpServers`; przykład zdalny `{url, headers}`. Lokalizacja pliku (Windows `%USERPROFILE%\.lmstudio\mcp.json`): WTÓRNE/NIEZWERYFIKOWANE (strona jej nie podaje). Od wersji 0.3.17 lokalne i zdalne serwery. Deeplink "Add to LM Studio". Transporty i prompts/resources: nie nazwane. Ostrzeżenie: serwery zjadają tokeny i przepełniają kontekst małych modeli (Czujka: zwięzłe odpowiedzi).
- **Źródło:** https://lmstudio.ai/docs/app/mcp

```json
{ "mcpServers": { "czujka": { "url": "http://127.0.0.1:47650/mcp" } } }
{ "mcpServers": { "czujka": { "command": "czujka", "args": ["mcp"] } } }
```

### B22. Aider

- Brak natywnego klienta MCP w wynikach wyszukiwania (są tylko serwery MCP opakowujące Aidera, np. `disler/aider-mcp-server`). Dokumentacji Aidera nie sprawdzono bezpośrednio => **WTÓRNE/NIEZWERYFIKOWANE**. Integracja: Aider nie wywoła Czujki; użyj CLI `czujka check` w `--lint-cmd`/`--test-cmd` albo pliku `CONVENTIONS.md` (NIEZWERYFIKOWANE).
- Źródło: https://mcpservers.org/servers/disler/aider-mcp-server (WTÓRNE)

### B23. Visual Studio 2022 (17.14+) / 2026

- **Pliki (PEWNE, kolejność odczytu):** `%USERPROFILE%\.mcp.json` (globalny), `<SOLUTIONDIR>\.vs\mcp.json` (użytkownik/solucja), `<SOLUTIONDIR>\.mcp.json` (VCS), `<SOLUTIONDIR>\.vscode\mcp.json`, `<SOLUTIONDIR>\.cursor\mcp.json`. Klucz `servers`. Przykład zdalny `{ "servers": { "github": { "url": ... } } }`, stdio z `type:"stdio"`. Narzędzia domyślnie wyłączone, użytkownik je włącza; zmiana listy (`tools/list_changed`) **resetuje zatwierdzenia** narzędzi (ochrona przed rug-pull); VS 2026 18.7+ pyta o ponowne zaufanie przy zmianie konfiguracji lub capabilities (tools, prompts, resources, instructions). Wspiera prompts, resources, sampling, OAuth (dowolny provider).
- **Wniosek:** zmiany nazw/opisów narzędzi Czujki między wersjami wywołają ponowne zatwierdzenia; trzymaj powierzchnię stabilną.
- **Źródło:** https://learn.microsoft.com/en-us/visualstudio/ide/mcp-servers

```json
{ "servers": { "czujka": { "url": "http://127.0.0.1:47650/mcp" } } }
{ "servers": { "czujka": { "type": "stdio", "command": "czujka", "args": ["mcp"] } } }
```

### B24. GitHub Copilot CLI

- **Pliki (PEWNE):** użytkownik `~/.copilot/mcp-config.json` (lub `$COPILOT_HOME`), projekt `.mcp.json` (od cwd do korzenia repo) i `.github/mcp.json`; bliższe wygrywają. Klucz `mcpServers`; `type`: `local` (stdio), `http`, `sse` (deprecated). Pole `tools` (`["*"]` domyślnie).
- **CLI (PEWNE):** `copilot mcp add NAZWA -- CMD ARGS`, `copilot mcp add --transport http NAZWA URL`; w sesji `/mcp add` (formularz).
- Instrukcje (`AGENTS.md`, `.github/copilot-instructions.md`): NIEZWERYFIKOWANE na tej stronie.
- **Źródło:** https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers

```json
{ "mcpServers": { "czujka": { "type": "http", "url": "http://127.0.0.1:47650/mcp", "tools": ["*"] } } }
{ "mcpServers": { "czujka": { "type": "local", "command": "czujka", "args": ["mcp"], "tools": ["*"] } } }
```

### B25. GitHub Copilot coding agent / code review (chmura)

- **PEWNE:** konfiguracja JSON w ustawieniach repozytorium (Settings > Copilot > MCP servers), `mcpServers`, `type` `local|stdio|http|sse`, **`tools` wymagane** (tablica; `"*"` wszystkie), sekrety w zmiennych `COPILOT_MCP_*`. Ograniczenia: **tylko narzędzia (bez resources i prompts)**, **OAuth nieobsługiwany**, narzędzia wołane bez pytania, w code review **tylko narzędzia z `readOnlyHint: true`**.
- **Wniosek:** agent chmurowy nie dosięgnie `127.0.0.1` użytkownika; Czujka w tym środowisku to tylko `stdio` uruchamiane w runnerze (wymaga binarki w `copilot-setup-steps`, NIEZWERYFIKOWANE) lub CLI w CI.
- **Źródło:** https://docs.github.com/en/copilot/how-tos/use-copilot-agents/cloud-agent/extend-cloud-agent-with-mcp

### B26. Antigravity (Google)

- **Pliki (PEWNE):** globalnie `~/.gemini/config/mcp_config.json`, workspace `<ws>/.agents/mcp_config.json`, pluginy `<plugin>/mcp_config.json`. Klucz `mcpServers`. Stdio: `command` (wymagane), `args`, `env`, `cwd`. Zdalny: **`serverUrl`** (lub `url`) + `headers`; **tylko Streamable HTTP, bez SSE i bez `httpUrl`**. Pola: `disabled`, `enabledTools`, `disabledTools`, `tools` (`eager`, `background`), `timeoutSeconds`.
- Limity: 300 s connect/list, 180 s na wywołanie; narzędzia ładowane leniwie (schemat dopiero na żądanie), `eager: true` zjada tokeny. Niekonfigurowane narzędzia w trybie Ask (pytanie o zgodę). UI: `/mcp` w CLI, MCP Store w IDE ("View raw config").
- Instrukcje: strona nie wspomina (GEMINI.md/AGENTS.md NIEZWERYFIKOWANE).
- **Źródło:** https://antigravity.google/docs/mcp

```json
{ "mcpServers": { "czujka": { "serverUrl": "http://127.0.0.1:47650/mcp" } } }
{ "mcpServers": { "czujka": { "command": "czujka", "args": ["mcp"] } } }
```

### B27. ChatGPT (web/desktop)

- **Częściowo PEWNE:** ChatGPT łączy własne serwery MCP jako "plugin" (Server URL lub "Secure MCP Tunnel"); transporty SSE i streaming HTTP; auth: OAuth (static, CIMD, DCR), brak lub mieszany. **Szanuje `readOnlyHint`; narzędzia bez niego są "write" i wymagają potwierdzenia.** Pierwsze 512 znaków `instructions` samowystarczalne. Strona nie mówi, czy localhost jest dozwolony; wymóg publicznego HTTPS lub tunelu: WTÓRNE/NIEZWERYFIKOWANE. Aplikacja ChatGPT desktop współdzieli konfigurację z Codexem (patrz B3), więc przez Codex `config.toml` lokalny serwer działa (PEWNE wg strony Codex).
- **Źródło:** https://developers.openai.com/api/docs/guides/developer-mode

---

## C. Wnioski projektowe

1. **Transporty (minimum pokrycia):**
   - **Streamable HTTP, jeden endpoint `POST /mcp`, odpowiedzi zawsze `application/json`**, bez SSE, bez sesji, GET/DELETE = 405; dual-era (legacy `initialize` + modern `server/discover`/`_meta`). Działa bezpośrednio w: Claude Code, Codex, opencode, Cursor, VS Code, Gemini CLI (`httpUrl`), Qwen (`httpUrl`), Windsurf/Devin, Zed, Cline, Roo, Kilo, Continue, Goose, JetBrains AI, Kiro, Amp, Crush, Warp, LM Studio, Visual Studio, Copilot CLI, Antigravity.
   - **Most stdio `czujka mcp`** (cienki proxy do HTTP lub samodzielny, odpowiadający na `initialize` i `server/discover`) dla klientów, które nie połączą się z `http://127.0.0.1`: **Claude Desktop** (config tylko stdio), Junie (niezweryfikowane), Amazon Q CLI (legacy), Aider-style integracje, środowiska chmurowe z binarką w runnerze. Stdio jest też "najpewniejszą" opcją w każdym klientem, bo to jedyny transport wspierany przez wszystkich.
   - **Nie implementować** starego HTTP+SSE (`GET /sse`): deprecated; jedyny klient domyślnie na SSE to Cline bez `type` oraz stare konfiguracje Gemini (`url`). Użytkownik dostaje gotowy wpis z właściwym `type`.
2. **Forma instalacji:** komenda `czujka install [--client X|--all]`, która:
   - wykrywa klientów (obecność plików/katalogów z tabeli) i **zapisuje wpis HTTP** (stdio jako fallback) **po pytaniu**, z kopią zapasową pliku, bez nadpisywania cudzych wpisów;
   - drukuje gotowy fragment (`czujka mcp-config --client cursor`) i komendy CLI (`claude mcp add ...`, `codex mcp add ...`, `gemini mcp add ...`, `code --add-mcp ...`, `kiro-cli mcp add ...`, `amp mcp add ...`, `qwen mcp add ...`, `opencode mcp add ...`, `copilot mcp add ...`);
   - wspólny `.mcp.json` w repo (`mcpServers` + `type:"http"`) pokrywa Claude Code, Copilot CLI, Visual Studio, Warp, VS Code (natywny format) i Continue (import JSON): jeden plik, wiele klientów. Uwaga: Visual Studio i `.vscode/mcp.json` wymagają klucza `servers`.
   - plik reguł "sprawdzaj zależności w Czujce" generować jako **jeden blok markdown** dopisywany do: `AGENTS.md` (Codex, opencode, Cursor, Windsurf/Devin, Amp, Kilo, Crush, Cline, Roo, Claude Code przez import), `CLAUDE.md` (Claude Code; można `@AGENTS.md`), `GEMINI.md` (Gemini CLI, lub `context.fileName` z `AGENTS.md`), `.github/copilot-instructions.md` (Copilot, VS, JetBrains Copilot), `.kiro/steering/czujka.md`, `.cursor/rules/czujka.mdc`, `.continue/rules`, `.windsurfrules`/`.devin/rules`. Pliki oznaczać markerami `<!-- czujka:begin -->...<!-- czujka:end -->`, by aktualizować bez dublowania.
   - Claude Code: dodatkowo skill `czujka/SKILL.md` w `.claude/skills/` (czytany też przez Crush z `~/.claude/skills/`) i opcjonalny hook `PostToolUse` na `Edit|Write` dla manifestów (`mcp_tool` lub `command`). To jedyne miejsce z realnym "wymuszeniem"; w innych klientach reguła w pliku instrukcji jest tylko prośbą do modelu.
3. **Nazwa serwera i narzędzi:**
   - Nazwa serwera: `czujka` (małe litery, bez podkreślnika i myślnika: Gemini dzieli po `_`, Claude Code buduje `mcp__czujka__<tool>`, VS/Copilot/Kiro mają własne prefiksy). Jedna nazwa we wszystkich klientach.
   - Nazwy narzędzi: `snake_case`, ASCII `[A-Za-z0-9_.-]`, spec dopuszcza do 128 znaków, ale **trzymaj się <= 40** (Gemini skraca >63 po dodaniu prefiksu; wiele API modeli ma limit ~64 znaków na nazwę funkcji: NIEZWERYFIKOWANE). Bez zbędnego prefiksu `czujka_` w nazwie narzędzia (klienci i tak dodają serwer): np. `check_package`, `check_manifest`, `scan_project`.
   - 5-10 narzędzi, opisy rzeczowe z "kiedy użyć", krytyczne na początku (limity opisów: Claude Code 4096/16 384; ChatGPT i Codex 512 dla `instructions`). Nazwy stabilne (VS resetuje zaufanie przy zmianie).
   - `readOnlyHint: true` na wszystkich narzędziach tylko czytających (ChatGPT, Copilot code review, mniej pytań o zgodę), `openWorldHint` jawnie (`true` jeśli Czujka pyta sieć o bazy podatności), `destructiveHint: false`.
   - Odpowiedzi: krótki tekst + `structuredContent`, <~20 000 tokenów, paginacja; stabilna kolejność w `tools/list`; `isError:true` z komunikatem do samonaprawy zamiast błędu protokołu.
4. **Czego unikać:**
   - SSE jako jedynego transportu, wymagania sesji (`Mcp-Session-Id`) i żądań serwer-do-klienta (sampling, elicitation, roots: Zed i część klientów ich nie wspiera, w 2026-07-28 deprecated).
   - Polegania na `prompts`/`resources` (Copilot coding agent: tylko narzędzia).
   - Wymagania OAuth dla lokalnego HTTP (Copilot coding agent go nie obsługuje; Codex domyślnie `auth=oauth`: przetestować brak nagłówka `WWW-Authenticate`). Autoryzację lokalną zrobić przez bind do `127.0.0.1` + Origin/Host; opcjonalny bearer token, ale wtedy każdy klient wymaga konfiguracji nagłówka.
   - Bindowania do `0.0.0.0`, braku walidacji `Origin`/`Host` (DNS rebinding).
   - Zależności od nazwy `type` w jednym formacie: pola różnią się (`url`/`httpUrl`/`serverUrl`/`streamableHttp`/`streamable-http`/`streamable_http`/`remote`): generator musi mieć tabelę per klient (patrz plik JSON).
   - Dużej liczby narzędzi i długich opisów (Amp, Antigravity, LM Studio ostrzegają o kontekście).
   - Zapisywania niczego na `stdout` mostu poza ramkami MCP (logi tylko `stderr`).
5. **Testy zgodności do dodania w CI Czujki:** `initialize` z wersjami `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`; żądanie modern z `_meta` i nagłówkami; `server/discover`; zła wersja => 400 `-32022`; brak `Mcp-Method` => 400 `-32020`; `GET` => 405; `Origin: https://evil.example` => 403; notyfikacja => 202; stdio: czystość stdout, EOF = wyjście. Oraz test dymny z realnym klientem (Claude Code, Codex, Gemini CLI, opencode) w CI.

## Luki i ostrzeżenia

- NIEZWERYFIKOWANE u źródła: limity liczby narzędzi (Cursor ~40, VS Code 128, Windsurf 100), limit ~64 znaków nazwy funkcji w API modeli, ścieżki Windows dla Zed, opencode (global), Claude Code, Gemini CLI, Goose (WTÓRNE ze źródeł pobocznych), LM Studio.
- Nie pobrano: dokumentacji Junie, Amazon Q (AWS docs zwróciło pusty tekst), skills/hooków Codexa, Gemini CLI (extensions/hooks), Cursor rules, szczegółów Amp skills, Roo Code stanu projektu, Aider (dokumentacja własna).
- Kilka domen dokumentacji przekierowuje na nieoczekiwane hosty (cursor.com -> docs.grok.com; developers.openai.com/codex -> learn.chatgpt.com; docs.windsurf.com -> docs.devin.ai; platform.openai.com -> developers.openai.com). Treść zgadza się z produktami, ale adresy URL mogą się zmieniać; traktuj je jako stan na 2026-12-02.
- Specyfikacja 2026-07-28 jest świeża (lipiec 2026): wiele klientów wciąż mówi legacy. Zachowanie klientów wobec serwera dual-era (np. sondowanie `server/discover` na stdio, `protocol:auto` w opencode) wymaga testów integracyjnych, nie tylko lektury.
