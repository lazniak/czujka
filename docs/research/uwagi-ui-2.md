# Uwagi panelu do serwera, runda 2 (2026-12-02)

Braki po stronie demona, które panel dziś obchodzi. Kolejność: od najważniejszych. Przy każdym: trasa, czego brakuje, proponowany kształt, jak panel radzi sobie do tego czasu.

## 1. Ostrzeżenia ostatniego skanu w statusie projektu

- Trasa: `GET /api/v1/projects/:id` (ProjectStatus) i `GET /api/v1/projects`.
- Brak: listy ostrzeżeń ostatniego skanu. Panel zna je tylko z odpowiedzi `POST /projects/:id/scan` w tej samej karcie. Po odświeżeniu stan „Skan niepełny: bramka zamknięta” nie ma listy przyczyn.
- Kształt: `lastScanWarnings: ScanWarning[]` (do 50 pozycji, `{ code, file?, detail? }`) obok `lastScanStatus` i `blockReasons`.
- Obejście: panel czyta `st.lastScanWarnings`, potem `st.project.lastScanWarnings`, potem wynik skanu z pamięci karty. Bez nich pisze „Serwer nie podał listy ostrzeżeń”.

## 2. Stan skanu w przeglądzie

- Trasa: `GET /api/v1/overview`, pole `projects[]`.
- Brak: `lastScanStatus` i `blocked`. Karta projektu na stronie startowej może pokazać zielone światło dla projektu z niepełnym skanem.
- Kształt: `projects[].lastScanStatus: "ok" | "partial" | "error" | null`, `projects[].blocked: boolean`. Najlepiej też `light` liczone z uwzględnieniem skanu (nigdy `ok` przy `partial` i `error`).
- Obejście: strona projektu sama nie pokazuje zieleni przy `partial` i `error`. Strona startowa jeszcze tak.

## 3. Wersja bezpieczna w liście znalezisk

- Trasa: `GET /api/v1/findings`.
- Brak: wersji, która zamyka wszystkie potwierdzone podatności składnika. Panel grupuje znaleziska po składniku i woła `POST /check` partiami po 500 tylko po `safeVersion`.
- Kształt: `GET /api/v1/findings?group=component` z pozycjami `{ component, projectId, findingIds, priority, dueAt, kevCount, safeVersion, count }` albo pole `safeVersion` przy każdym znalezisku podatności.
- Obejście: `lib/check.js`, wynik trzymany 5 minut w pamięci. Przy błędzie panel pokazuje najwyższą wersję naprawioną z listy („co najmniej do”).

## 4. Zbiorcza zmiana statusu

- Trasa: brak. Dziś tylko `PATCH /api/v1/findings/:id`.
- Brak: jednego żądania dla „Widziane” na karcie grupy (dziesiątki wpisów jednej paczki).
- Kształt: `PATCH /api/v1/findings` z `{ ids: number[], status, reason?, until? }`, odpowiedź `{ items: Finding[], failed: [{ id, code }] }`, jedna linia w dzienniku.
- Obejście: panel wysyła po jednym żądaniu, najwyżej 4 naraz, i podaje w komunikacie, ile się udało.

## 5. Powolne `/stats`

- Trasa: `GET /api/v1/stats` trwa około 6,5 s na prawdziwej bazie.
- Kształt: wynik w pamięci podręcznej odświeżanej po aktualizacji źródeł, albo podział na `/stats/local` (szybkie, z projektów) i `/stats/database`.
- Obejście: sekcja lokalna z `/overview` od razu, sekcja bazy osobno z limitem 90 s i przyciskiem „Spróbuj ponownie”.

## 6. `totalCapped` w stronach wyników

- Trasa: `GET /api/v1/advisories` (i każda Page z sufitem liczenia).
- Brak: znacznika, że `total` to sufit 100 000.
- Kształt: `totalCapped: true` w Page.
- Obejście: panel traktuje `total >= 100000` jako „ponad N”.

## 7. Prefiksy identyfikatorów w `/sources`

- Trasa: `GET /api/v1/sources`.
- Brak: prefiksów rodzin licencyjnych OSV (`PREFIX_FAMILY` w `src/feeds/sources.ts` nie wychodzi przez API).
- Kształt: `idPrefixes: string[]` przy źródłach `osv-*`.
- Obejście: lustro tabeli w `lib/licences.js`, test w `test/ui/logic.test.ts` pilnuje zgodności z serwerem.

## 8. Linki w liście znalezisk

- Trasa: `GET /api/v1/findings`.
- Brak: `links` (są tylko w szczegółach). Karta grupy pokazuje linki per wpis tylko z identyfikatora.
- Kształt: `links: string[]` (do 3) przy każdej pozycji.

## 9. Parametry powiadomień

- Trasa: `GET /api/v1/notifications`.
- Uwaga: panel czyta dziś prawdziwe nazwy (`projectName`, `refId`, `package`, `version`, `fixedVersion`, `priority`, `from`, `count`, `summary`, `blockAt`, `P1`, `P2`, `feedId`, `errorCode`, `failed`, `first`). Prośba: nie zmieniać ich bez zmiany słowników panelu, a nowy kod powiadomienia zgłaszać w tym pliku.

## 10. `/clients` około 1 s

- Trasa: `GET /api/v1/clients`.
- Kształt: wykrywanie agentów w tle po starcie i przy zmianie plików, odpowiedź z pamięci.

## Sesja: czego panel oczekuje od serwera (S-06, S-11)

- `GET /login?code=<kod>`: 302 na `/#k=<sekret>`, sekret base64url 16–128 znaków, nagłówek `Referrer-Policy: no-referrer`. Zły kod: 302 bez `k=`.
- Każde `/api/v1/*` poza `/ping` i `/stream` wymaga `X-Czujka-Session`. Brak albo zły nagłówek: 401 `auth.required`. Panel nie wysyła ciasteczek (`credentials: "omit"`).
- `POST /api/v1/stream/ticket` (z nagłówkiem sesji, `X-Czujka: 1`, JSON): `{ ticket, expiresInMs }`, bilet jednorazowy, 30 s.
- `GET /api/v1/stream?ticket=<bilet>`: zużyty albo przeterminowany bilet daje 401. Panel przy każdym ponownym połączeniu bierze nowy bilet. Limit połączeń: kod `stream.limit` (panel ma dla niego zdanie).
- `POST /api/v1/logout`: unieważnia sesję z nagłówka, 204.
- Pobrania (SBOM, eksporty) idą przez `fetch` z nagłówkiem sesji i Blob, więc trasy pobrań nie potrzebują innej autoryzacji.
- Kody błędów, które panel już tłumaczy: `daemon.impostor`, `daemon.port_in_use`, `daemon.home_insecure`, `scan.failed`, `scan.incomplete`, `scan.busy`, `scan.timeout`, `gitignore.invalid`, `manifest.parse_failed`, `file.too_large`, `scan.limit_files`, `scan.limit_depth`, `no_clean_version`, `path.not_local`, `path.not_absolute`, `path.invalid`, `path.not_found`, `client.token_in_config`, `feed_disabled_by_user`, `guidelines.weakening_refused`, `stream.ticket_invalid`, `session.expired`.
