# Uwagi z implementacji HTTP i MCP

Stan: 2 grudnia 2026. Autor: agent modułów `src/http` i `src/mcp`. Specyfikację czytano u źródła (modelcontextprotocol.io, wersje 2026-07-28 i 2025-11-25, oraz `schema.ts` 2026-07-28 z repozytorium specyfikacji).

## 1. Research a specyfikacja: różnice (wygrywa specyfikacja)

| Temat | `klienci-mcp.md` | Specyfikacja | Co zrobiono |
|---|---|---|---|
| Kody błędów aplikacji | „`-32000..-32019` implementacyjne” | 2026-07-28 (basic/index, Error Codes): podzakres `-32000..-32019` to „legacy”, nowe implementacje SHOULD NOT go używać; własne kody SHOULD leżeć poza `-32768..-32000`. | Kody własne: `-31001` brak/zły token, `-31002` demon nie działa (most stdio), `-31003` odrzucony Origin/Host. |
| Brak pól `_meta` w żądaniu modern | nie opisane | Brak wymaganego `io.modelcontextprotocol/protocolVersion` lub `clientCapabilities` = `-32602`, HTTP 400. | Tak zaimplementowane. |
| Zasób nie istnieje | nie opisane | 2026-07-28: `-32602` (zmiana z `-32002`); 2025-11-25 i starsze: `-32002`. | Kod zależy od epoki żądania. |
| `structuredContent` + JSON w tekście | „dodaj serializowany JSON w `content[0].text`” | SHOULD w obu wersjach („for backwards compatibility”). `structuredContent` istnieje od 2025-06-18. | Świadome odstępstwo od SHOULD: dla 2025-06-18 i nowszych `content[0].text` to zwięzłe podsumowanie dla modelu (werdykt, co zrobić, linki, wiek danych), dane w `structuredContent`. Dla 2024-11-05 i 2025-03-26 (bez `structuredContent`) JSON idzie jako drugi blok tekstu. Powód: limit kontekstu agentów; podwójne dane zjadają budżet tokenów bez zysku. |
| Wsadowe tablice JSON-RPC | nie opisane | Dodane w 2025-03-26, usunięte w 2025-06-18; `JSONRPCMessage` 2026-07-28 nie zawiera tablic. | Tablice tylko przy wersji 2025-03-26 (także przy braku nagłówka, który oznacza 2025-03-26); `initialize` w tablicy odrzucany. |
| Powiadomienia w epoce modern | „202” | 2026-07-28 nie definiuje wymagań nagłówków dla POST z powiadomieniem. | Powiadomienia i odpowiedzi klienta: 202 bez walidacji nagłówków modern. |
| Nieznany `MCP-Protocol-Version` (legacy) | „400” | 2025-11-25: tylko „400”. | 400 z ciałem `-32022` i listą `supported` (to samo znaczenie co w 2026-07-28, pomaga klientowi). |
| Nieznana metoda / błędy | modern 404 `-32601` | zgodne; `ping` usunięty w 2026-07-28. | `ping` tylko w epoce legacy; w modern 404 `-32601`. |
| Walidacja argumentów narzędzia | „`isError` z komunikatem” | 2026-07-28 i 2025-11-25: błędy walidacji wejścia to Tool Execution Errors (`isError`), nieznane narzędzie i zły kształt `CallToolRequest` to błąd protokołu `-32602`. | Tak zaimplementowane (własny walidator JSON Schema na podzbiorze słów kluczowych, których używamy). |
| `Mcp-Name` | „Base64 dla nie-ASCII” | Serwer MUSI zdekodować `=?base64?…?=` przed porównaniem; zły format = `-32020`. | Tak; most stdio koduje tak samo. |

## 2. Kontrakt (`src/core`): propozycje zmian

Obejścia są lokalne, w moich plikach; nic w `src/core` nie zmieniłem.

1. **`MCP_PROTOCOL_VERSIONS` (config.ts) nie zawiera `2026-07-28`.** Pełna lista jest w `src/mcp/versions.ts` (`MODERN_VERSIONS` + legacy z config). Propozycja: dopisać w config osobną stałą `MCP_MODERN_VERSIONS = ["2026-07-28"]` i z niej korzystać.
2. **`McpModule.handle(message, ctx)`**: `ctx` nie niesie wersji z nagłówka `MCP-Protocol-Version`, a od niej zależy kształt odpowiedzi legacy (np. `structuredContent`, `title`, adnotacje). Implementacja przyjmuje szerszy `ctx` z opcjonalnym `protocolVersion` (zgodny strukturalnie). Propozycja: dodać `protocolVersion?: string` do kontraktu.
3. **`createHttpServer(..., opts)`**: dodane opcjonalne `host` wyłącznie po to, by test sprawdził odmowę startu na innym adresie niż `127.0.0.1`. Propozycja: dopisać do kontraktu albo zostawić jako wewnętrzne.
4. **Brak metod silnika** dla tras z `docs/API.md`: `GET /eol`, `GET /kev`, `GET|POST|DELETE /saved-queries`, `DELETE /projects/:id/ignores/:ruleId`. Obejście w `src/http/routes.ts`: zapytania tylko do odczytu na tabelach publicznych `eol`, `eol_product`, `kev`, `epss`; prosty CRUD na `saved_query`; usunięcie wyjątku przez `setGuidelines` z odfiltrowaną listą. Propozycja: `EngineModule.listEol(q)`, `listKev(q)`, `savedQueries.{list,add,remove}`, `removeIgnore(id, ruleId, actor)`.
5. **„Nie znaleziono” z silnika**: warstwa MCP rozpoznaje brak projektu po `CzujkaError` ze statusem 404. Silnik powinien rzucać `CzujkaError("project.not_found", 404)` (i analogicznie dla innych bytów).
6. **Linki w znaleziskach**: widoki dla agenta czytają opcjonalnie `evidence.links` (string[]), `evidence.link`, `evidence.file`, `evidence.line`. Propozycja: silnik wypełnia te pola konsekwentnie; inaczej link to tylko strona wpisu (OSV, GHSA, CVE) i rejestr paczki.
7. **Tożsamość klienta legacy po HTTP**: serwer jest bezstanowy (bez sesji), więc po `initialize` nie wie, kto woła; w dzienniku zostaje `mcp:unknown`. Most stdio przekazuje nazwę nagłówkiem `X-Czujka-Client` (wartość jak `Mcp-Name`, z kodowaniem Base64). Propozycja dla `platform.clients.connect` (transport HTTP): dopisywać w konfiguracji klienta nagłówki `Authorization: Bearer …` i `X-Czujka-Client: <id klienta>`.
8. **Sesje panelu** trzymane są w ustawieniu `auth.sessions` (tabela prywatna `setting`, tylko SHA-256). `GET/PATCH /settings` go nie pokazuje ani nie przyjmuje.

## 3. Uzupełnienia do `docs/API.md` (poza moim zakresem plików)

- `POST /feeds/update`: `409 feeds.busy`, gdy aktualizacja już trwa; `404 feed.not_found` dla nieznanego `feedId`.
- Kody bramek: `413 security.body_too_large`, `421 security.host_rejected`, `403 security.origin_rejected`, `403 security.cross_site`, `405 request.method_not_allowed` (z `Allow`), `404 route.not_found`, `400 request.invalid` (`data: {field, reason}`), `400 request.invalid_json`, `500 internal`.
- `GET /login`: `429 auth.rate_limited` po 10 nieudanych próbach w minucie.
- `GET /stream`: `429 stream.limit` powyżej 20 strumieni.
- `PATCH /findings/:id`: `400 finding.status_forbidden` dla `fixed`.
- `DELETE /projects/:id/ignores/:ruleId`: `404 ignore.not_found`.
- `POST /mcp`: `415` przy innym `Content-Type` niż `application/json`; `401` z ciałem JSON-RPC (`-31001`) i `WWW-Authenticate: Bearer realm="czujka"` bez `resource_metadata`.
- Żądania `DELETE` też wymagają `Content-Type: application/json` i `X-Czujka: 1` (reguła wspólna); panel musi je wysyłać.

## 4. Znane słabości

- Filtr `minSeverity` w `list_findings` działa po stronicowaniu silnika: strona bywa krótsza, `total` liczy też ukryte (odpowiedź podaje `hiddenBelowMinSeverity`). Lepiej przenieść filtr do `FindingQuery`.
- Limit prób logowania jest globalny: lokalny napastnik może na minutę zablokować logowanie panelu (bez wpływu na token CLI).
- Token jest czytany przy starcie serwera; podmiana pliku wymaga restartu demona.
- Cięcie odpowiedzi pod limit 60 000 znaków jest dokładne dla list (wyszukiwanie binarne po liczbie pozycji); dla odpowiedzi nielistowych (np. `get_advisory`) obcinany jest tekst, dane strukturalne mają twarde limity liczby pozycji.
- `check_config` w trybie `path` czyta dowolny plik czytelny dla użytkownika (zwraca tylko trafienia reguł, zgodnie z kontraktem skanera); limit 1 MB.
- Brak testu dymnego z prawdziwymi klientami (Claude Code, Codex, Gemini CLI, opencode); zgodność sprawdzona testami protokołu z obu epok.
