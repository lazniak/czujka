# Czujka: REST API panelu i CLI

Baza: `http://127.0.0.1:47650/api/v1`. Typy odpowiedzi: `src/core/types.ts` i `src/core/contracts.ts` (nazwy w nawiasach kwadratowych). Wszystko w JSON, UTF-8.

## Reguły wspólne

- **Uwierzytelnienie.** Nagłówek `X-Czujka-Session: <sekret sesji>` (panel) albo `Authorization: Bearer <token z pliku run/token>` (CLI, most, zasobnik). Ciasteczko nie uwierzytelnia niczego (S-06); przeglądarka, która przysyła stare ciasteczko `czujka_session` z wcześniejszej kompilacji, dostaje `Set-Cookie` z `Max-Age=0`. Bez uwierzytelnienia `401 {"error":{"code":"auth.required"}}`. Wyjątki: `GET /api/v1/ping`, `GET /login`, pliki statyczne panelu, `GET /api/v1/stream?ticket=` (bilet zamiast nagłówka).
- **Klient sprawdza demona, zanim wyśle token (S-05).** Przed każdym żądaniem z `Authorization` CLI, most stdio, `czujka open` i zasobnik wysyłają `GET /api/v1/ping?nonce=<losowe>` i porównują `proof` w stałym czasie. Program, który zajął port i nie zna tokenu, nie dostaje niczego: CLI kończy kodem 3 z `daemon.impostor`. Odpowiedź `429`, `503`, `408` albo przekroczony czas to demon zajęty, nie podszywacz (N-09): klient ponawia 3 razy co 200 ms, potem kończy kodem 3 z `daemon.busy` („demon zajęty”) i nie wysyła tokenu. Demon nie zdejmuje `run/daemon.lock`, dopóki jego pid żyje i należy do Czujki (Linux: `/proc/<pid>/exe`; Windows: żywy pid uruchomiony po ostatnim starcie systemu).
- **Kolejność bramek (S-18).** Host, Origin, uwierzytelnienie i nagłówki są sprawdzane, zanim serwer przeczyta ciało. Ciało czyta najwyżej 32 żądania naraz (`503 request.busy`), każde najdłużej 10 s (`408 security.body_timeout`). Klucze `__proto__`, `constructor` i `prototype` w dowolnym miejscu JSON-a: `400 security.proto_key`.
- **Poświadczenie sprawdzane drugi raz (U-05).** Po odczycie ciała, tuż przed obsługą, demon sprawdza poświadczenie jeszcze raz: token musi być tym samym pokoleniem co przy uwierzytelnieniu (rotacja w trakcie odczytu ciała go unieważnia), sesja nadal aktywna (wylogowanie albo wygaśnięcie w trakcie). Inaczej `401 auth.required` i zdarzenie `security` `security.credential_expired` z `data:{method, path, area}` (`area`: `api` albo `mcp`). To samo dla `POST /mcp` (401 JSON-RPC) i dla żądania bez tokenu, gdy w trakcie włączono `mcp.requireToken`.
- **Token nigdy w odpowiedzi dla sesji panelu (U-02).** Żadna trasa nie zwraca tokenu sesji panelu, także w `data` błędu. Ostatnia osłona: każde ciało JSON i każde zdarzenie strumienia wysyłane sesji przechodzi przez filtr, który zamienia token w każdym zapisie (surowy, base64 z i bez dopełnienia, hex, base64 i hex tekstu tokenu) na `[redacted]`; trafienie zapisuje zdarzenie `security` `security.token_redacted` z `data:{path}` (to zawsze błąd w kodzie, nie stan normalny).
- **Żądania zmieniające stan** (`POST`, `PATCH`, `PUT`, `DELETE`): wymagane `Content-Type: application/json` i `X-Czujka: 1`. Inaczej `400 request.header_missing`.
- **Host i Origin.** `Host` spoza listy: `421 security.host_rejected`. `Origin` obecny i obcy: `403 security.origin_rejected`.
- **Błąd.** `{"error":{"code":"<kod>","data":{…}}}` i właściwy status HTTP. Panel tłumaczy kod przez słownik (`error.<kod>`); nieznany kod pokazuje jako tekst zapasowy.
- **Stronicowanie.** `limit` (domyślnie 50, najwyżej 200) i `offset`. Odpowiedź: `{items,total,limit,offset}` [Page].
- **Czas.** Milisekundy Unix (liczba) albo data `RRRR-MM-DD` (tekst), jak w typach.
- Nagłówki każdej odpowiedzi: `Cache-Control: no-store` (API), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, CSP z `docs/ARCHITEKTURA.md` §7.

## Sesja

| Metoda i ścieżka | Opis |
|---|---|
| `GET /api/v1/ping` | `{name:"czujka",version,ok:true}`. Bez uwierzytelnienia, do sprawdzenia, czy demon żyje. |
| `GET /api/v1/ping?nonce=<n>` | Jak wyżej plus `proof` = base64url(HMAC-SHA256(klucz = token, wiadomość = `czujka-ping\|<n>\|<port>`)). `n`: base64url 16 do 64 losowych bajtów, inaczej `400 request.invalid`. Bez limitu częstotliwości (N-09: limit pozwalał zablokować CLI zalewem pingów; HMAC pod kluczem 256 bitów nie daje się odgadnąć z dowodów). Port jest w wiadomości HMAC, więc przekaźnik na innym porcie nie przechodzi weryfikacji. Token nigdy nie opuszcza klienta. |
| `GET /login?code=<kod>` | Wymienia jednorazowy kod (60 s, jedno użycie) na sesję: `302 /#k=<sekret sesji>` (128 bitów, base64url, 22 znaki). Sekret jest we fragmencie, więc nie trafia do serwera, logów ani nagłówka `Referer`. Zły albo zużyty kod: po 250 ms `302 /#/locked`. Bez globalnej blokady po błędach. |
| `POST /api/v1/auth/code` | Tylko z tokenem Bearer (sesja nie wystarcza). Zwraca `{code,url}` dla `czujka open` i zasobnika. |
| `POST /api/v1/auth/token/rotate` | Tylko z tokenem Bearer. Sesja panelu dostaje `401`. Nowy token w `run/token`, stary przestaje działać od razu. Kończy też wszystkie sesje panelu, bilety strumienia i wszystkie strumienie zdarzeń, także otwarte samym tokenem (N-06, T-02); w dzienniku jeden wpis `auth.token_rotated` (`admin`, `data:{sessionsEnded, streamsClosed}`). Odpowiedź `{rotated:true}`. CLI: `czujka token rotate` (bez działającego demona zmienia plik i czyści `auth.sessions` w bazie), potem panel trzeba otworzyć od nowa (`czujka open`). |
| `GET /api/v1/session` | `{authenticated:true, version, settings:{…}, platform, home}`. Panel woła na starcie; `200` tylko dla ważnej sesji albo tokenu (N-12), `401` oznacza ekran „zablokowane”. |
| `POST /api/v1/logout` | Kasuje sesję z nagłówka `X-Czujka-Session`, jej niewykorzystane bilety strumienia i zamyka jej otwarte strumienie zdarzeń (T-02). `204`. |
| `POST /api/v1/stream/ticket` | Sesja albo token. `{ticket, expiresInMs:30000}`: bilet 128 bitów do jednego otwarcia strumienia. Bilet zapisuje poświadczenie z chwili wydania: bilet sesji, która w międzyczasie wygasła albo została zakończona, i bilet tokenu wydany przed rotacją dają `401 auth.required` (T-02, U-05). Strumień otwarty biletem tokenu żyje tylko w pokoleniu tokenu z chwili wydania biletu. Najwyżej 8 żywych biletów na poświadczenie (dziewiąty wypycha najstarszy tego samego właściciela) i 200 razem; przy pełnej puli traci bilet właściciel, który ma ich najwięcej, nigdy ktoś inny (U-17). |

### Sesja panelu (kontrakt dla `src/ui`)

1. Po `302 /#k=<sekret>` panel czyta fragment, zapisuje sekret w `sessionStorage` pod kluczem `czujka.session` (sekret ginie z kartą; pozostałość w `localStorage` ze starszych wersji panel usuwa) i od razu czyści adres (`history.replaceState(null, "", "/")`).
2. Każde żądanie do `/api/v1` niesie nagłówek `X-Czujka-Session: <sekret>`. Panel nie używa ciasteczek.
3. Sesja żyje 12 godzin od ostatniego użycia (przedłuża się sama, zapis co 15 min), najdłużej 7 dni od logowania (N-06). Rotacja tokenu kończy wszystkie sesje. Najwyżej 20 sesji; nowa wypiera najstarszą. Serwer trzyma tylko SHA-256 sekretu.
4. `401` na dowolnym żądaniu: panel usuwa `czujka.session` i pokazuje ekran „zablokowane” (`czujka open` loguje od nowa).
5. Strumień zdarzeń: `POST /api/v1/stream/ticket`, potem `new EventSource("/api/v1/stream?ticket=" + ticket)`. Bilet działa raz i 30 s; po zerwaniu połączenia panel pobiera nowy bilet (EventSource sam ponowiłby zużyty).
6. Pobrania (SBOM): `fetch` z nagłówkiem sesji, potem `Blob` i `URL.createObjectURL`; nigdy link z sekretem w adresie.
7. Wylogowanie: `POST /api/v1/logout` z nagłówkiem, potem usunięcie `czujka.session`.

### `czujka open` (S-11)

Kod logowania nie trafia na linię poleceń (argumenty procesów widzą inni użytkownicy). CLI zapisuje `run/open-<32 znaki>.html` (tylko właściciel, zapis atomowy) z samym `<meta http-equiv="refresh">` na `http://127.0.0.1:<port>/login?code=…`, otwiera przeglądarkę na adresie `file:///…` tego pliku, czeka 5 s i kasuje plik (N-18). Demon przy starcie usuwa pozostałości starsze niż 10 s, a potem co sekundę (okres `stopPollMs`) te starsze niż 9 s: przy działającym demonie plik żyje najwyżej 10 s (dłużej tylko, gdy pętla zdarzeń demona stoi). `czujka open --print` nadal wypisuje adres z kodem (na żądanie użytkownika).

## Przegląd i projekty

| Metoda i ścieżka | Ciało / parametry | Odpowiedź |
|---|---|---|
| `GET /overview` | | [Overview]. Każdy wiersz `projects[]` ma `stale` jak w `GET /projects`. |
| `GET /projects` | | `{items:[ProjectStatus]}`. `stale` przy każdym projekcie: `true` (pliki mogły się zmienić od skanu), `false` (pokazane jako aktualne) albo `null` (lista nie zdążyła sprawdzić w budżecie 250 ms na całą listę; panel nie pokazuje wtedy zielonego). Wynik `true` jest pamiętany do następnego skanu, wynik `false` lista bierze z pamięci najwyżej 5 s. Projekt systemowy: zawsze `false`. |
| `POST /projects` | [ProjectInput] (`path` wymagany dla `kind:"repo"`) | [Project] `201`. Odmowy ścieżki: `400 project.path_not_absolute`, `project.path_not_found`, `project.path_not_dir`, `path.not_local`, `project.path_forbidden` (korzeń dysku albo sam katalog domowy), `project.path_contains_home` (folder, który zawiera katalog domowy, np. `C:\Users`, `/home`; T-08). To samo przy zmianie `path` w `PATCH`. |
| `GET /projects/:id` | | [ProjectStatus] i `gate`. Pole `stale`: `true`, gdy zapisany stan może różnić się od plików (skan sprzed restartu demona, zmieniony plik albo folder, który skan czytał, przekroczony limit list, pominięta ścieżka albo reguła, której data przeglądu minęła po skanie). Ta trasa sprawdza zawsze do końca, bez budżetu. Agent dostaje wtedy zamkniętą bramkę `project.stale` (U-06). `gate: {blocked, blockReasons, related:[{id, name, path, relation:"contains"\|"inside", blocked, stale, blockReasons}], relatedTotal}`: bramka złożona, ta sama co w `project_status` (T-01, U-01): zablokowany albo nieświeży zarejestrowany projekt wokół lub w środku zamyka ją (`project.enclosing`, `project.nested`, `project.enclosing_stale`, `project.nested_stale`), a `stale: true` dodaje `project.stale`. `related` najwyżej 20 wpisów, zablokowane i nieświeże pierwsze. `reviews: [{key, until, expired}]`: ustawienia luzujące bramkę z datą przeglądu (patrz `Guidelines.reviewBy`). Własne `blocked`/`blockReasons` statusu zostają bramką samego projektu. |
| `PATCH /projects/:id` | [ProjectInput] częściowo | [Project] |
| `DELETE /projects/:id` | | `204` |
| `POST /projects/:id/scan` | `{confirmVanished?}` | [ScanSummary] (czeka na koniec skanu) z bramką złożoną: ta sama funkcja silnika (`src/engine/composite.ts`) odpowiada MCP `scan_project`, tej trasie, przyciskowi w panelu i `czujka scan`. Po skanie projektu skanuje ponownie zarejestrowane projekty wokół i w środku (po najwyżej 16), a `blocked` i `blockReasons` liczą ich bramki (`project.nested`, `project.enclosing`, `project.nested_stale`, `project.enclosing_stale`). Dodatkowe pola: `ownBlocked`, `ownBlockReasons` (bramka samego projektu), `related` (jak w `GET /projects/:id`), `relatedTotal`, `rescanned: {enclosing, inside, failed}`. `czujka scan` wypisuje powód i listę projektów obok, kod wyjścia 1 przy zamkniętej bramce złożonej. `confirmVanished: true` to decyzja człowieka (panel, CLI `czujka scan --confirm-vanished`): potwierdza, że pliki z ostrzeżeń `source.vanished` zniknęły na stałe. Ich składniki są odrzucane, a znaleziska zamykane z powodem `source.vanished` (zdarzenie `source.vanished_confirmed`, `admin`, `warn`). Bez niego plik, który zniknął, zostawia znaleziska otwarte, a bramkę zamkniętą (powód `source.vanished`, ostrzeżenie z liczbą znalezisk w `detail`; zdarzenie `source.vanished`, `security`). Silnik odmawia potwierdzenia aktorowi agenta: `403 scan.confirm_human_only`. Inne pola w ciele: `400 request.invalid`. |
| `PUT /projects/:id/guidelines` | [Guidelines] (także `gateExemptEcosystems`: ekosystemy, dla których brak danych nie zamyka bramki; ustawia tylko człowiek, MCP może je wyłącznie usuwać; oraz `reviewBy`, niżej) | [Project] |
| `POST /projects/:id/ignores` | `{id,package?,reason,until}` | [Project] |
| `DELETE /projects/:id/ignores/:ruleId` | | [Project] |
| `GET /projects/:id/components` | `q, ecosystem, limit, offset` | [Page] składników z licznikiem znalezisk |
| `GET /projects/:id/sbom` | | CycloneDX 1.6 JSON (`Content-Disposition: attachment`) |
| `POST /system/scan` | | [ScanSummary] projektu typu `system` |
| `GET /fs/dirs?path=` | pusta ścieżka = dyski albo katalog domowy | `{path, parent, dirs:[{name, path, isRepo}]}`. Tylko nazwy folderów, nigdy plików. Tylko dyski lokalne (w Windows stałe, typ z `GetDriveTypeW`); ścieżki UNC i urządzeń (`\\host\…`, `//host/…`, `\\?\…`, `\\.\…`): `400 fs.not_local` (S-13). To samo dotyczy `path` projektu i `cache.dir` (`400 request.invalid`, `reason: "local_path_expected"`). Każda ścieżka z zewnątrz (ten parametr, `path` projektu w `POST`/`PATCH /projects`, `cache.dir`, `czujka scan`) przechodzi przez `resolveLocalPath`, zanim system plików cokolwiek otworzy: dysk zmapowany na udział (typ dysku) i dowiązanie albo punkt połączenia prowadzący na udział dają `400 fs.not_local` (przeglądarka) albo `400 path.not_local` (projekt), bez kontaktu z udziałem (T-08). Dysk o typie nieznanym (`GetDriveTypeW` = 0) albo bez katalogu głównego (1) też nie jest lokalny: `path.not_local` z `reason` `drive_unknown` albo `drive_missing`; pojedynczy nieudany odczyt typu: `drive_type_unreadable` (U-16). Gdy typu dysku nie da się czytać wcale (brak `bun:ffi`), ścieżki działają dalej, ale demon zapisuje przy starcie zdarzenie `security` `daemon.drive_type_unavailable`, a samokontrola `paths.drive_type` daje `warn` z `data:{reason:"drive_type_unavailable"}` (dysk zmapowany na udział nie byłby wtedy rozpoznany). Wpis `.git` (znacznik `isRepo`) jest czytany przez `lstat`, bez podążania za dowiązaniem. Przed listowaniem folder jest otwierany, a ścieżka, na którą wskazuje uchwyt, porównana ze sprawdzoną (S-13): folder podmieniony w tym czasie daje `409 fs.changed`, uchwyt na udziale `400 fs.not_local`; w Windows uchwyt trzymany na czas listowania nie pozwala przemianować folderu ani folderów nad nim. Segment ścieżki kończący się kropką lub spacją (Windows): `400 path.invalid` z `reason:"trailing_dot_or_space"`. Katalog danych (`CZUJKA_HOME`, `--home`) przechodzi tę samą kontrolę przy starcie demona; inaczej `daemon.home_not_local`. |

### Daty przeglądu wyjątków bramki (`Guidelines.reviewBy`)

Ustawienia, które luzują bramkę: `blockAt: "never"`, `minSeverity` (inne niż `unknown`), niepuste `exclude` (także plik pominięty z panelu), `disabledRules` i `gateExemptEcosystems`. Każde ma datę przeglądu w `reviewBy: {blockAt?, minSeverity?, exclude?, disabledRules?, gateExemptEcosystems?}` (`RRRR-MM-DD`, dzień lokalny). Po tej dacie (od następnego dnia) ustawienie jest czytane tak, jakby go nie było: bramka wraca do `P1`, skan czyta pominięte ścieżki i reguły, wyłączony ekosystem znów zamyka bramkę bez danych, agenci widzą każdą wagę (fail closed). Zapisany stan projektu z pominiętymi ścieżkami staje się wtedy `stale`. Raz na ustawienie i datę demon zapisuje powiadomienie i zdarzenie `admin` `guidelines.review_expired` (`{projectId, setting, until}`); panel pokazuje wyjątek jako wygasły z przyciskiem odnowienia.

- Datę ustawia tylko człowiek (`PATCH /projects/:id`, `PUT /projects/:id/guidelines`, panel). Nowa data musi być po dzisiejszym dniu i najwyżej 180 dni naprzód: `400 review.until_invalid`, `review.until_past`, `review.until_too_far` (`data: {field, maxDays}`). Data równa zapisanej zostaje, nawet gdy minęła (zapis innego pola nie wymaga odnowienia). Ustawienie luzujące bez daty dostaje zapisaną datę albo dziś + 90 dni.
- MCP nie przyjmuje `reviewBy` (`set_guidelines`: `guidelines.invalid`). Agent nigdy nie przesuwa daty na później, a ustawienie luzujące dodane przez agenta bez daty od razu nie działa. Projekt rejestrowany przez agenta wewnątrz projektu człowieka dziedziczy jego daty (najwcześniejsze).
- Migracja: przy pierwszym starcie po aktualizacji (ustawienie `migration.reviewDates`) każde ustawienie luzujące zapisane wcześniej bez daty dostaje dziś + 90 dni, zdarzenie `admin` `guidelines.review_migrated` (`{projectId, reviewBy}`) na projekt. Działa więc jak dotąd przez 90 dni, potem czeka na człowieka.

## Znaleziska

| Metoda i ścieżka | Parametry | Odpowiedź |
|---|---|---|
| `GET /findings` | `project, status (lista po przecinku), priority, kind, fixReason, q, overdue, sort, limit, offset` | [Page] of [Finding]. `fixReason` (lista po przecinku) zawęża do zamkniętych z danym powodem, np. `status=fixed&fixReason=advisory.withdrawn` (panel: sekcja „Wycofane przez źródło”). Każde znalezisko ma `fixReason` i `withdrawnAt` (opis niżej). |
| `GET /findings/:id` | | [Finding] + `advisory` [AdvisoryDetail] albo `rule` [ConfigRuleInfo] albo `eol` [EolRow] |
| `PATCH /findings/:id` | `{status:"acknowledged"|"ignored"|"open", reason?, until?}`. `ignored` wymaga `reason` i `until`. `fixed` jest zabronione (nadaje je skan). | [Finding] |

## Baza publiczna (eksplorator)

| Metoda i ścieżka | Parametry | Odpowiedź |
|---|---|---|
| `GET /advisories` | pola [AdvisorySearch]; listy po przecinku | [Page] of [AdvisoryListItem] |
| `GET /advisories/:id` | identyfikator albo alias (`CVE-…`) | [AdvisoryDetail], `404 advisory.not_found`. Pola opcjonalnych źródeł NVD i listy CVE: `cveData` (rekordy CVE wpisu: `cveId`, `feedId` `nvd` albo `cvelist`, `state`, `rejected`, oceny CVSS 3 i 4 z wektorami, `cwe`, `summary` jako cytat) i `enriched` (`severity`, `cvss`, `cwe`: które pola pochodzą z tych danych, bo wpis ich nie ma, i z którego źródła). Własne wartości wpisu zawsze wygrywają. |
| `GET /packages/:ecosystem/:name` | nazwa zakodowana w URL (także `@scope/x`) | wynik `packageHistory()` |
| `POST /check` | `{packages:[PackageQuery]}` (do 500) | `{items:[PackageCheck]}` |
| `GET /tech` | `name, version` | [TechCheck]; przy włączonym NVD i wersji z co najmniej dwiema liczbami także `cves` (do 50 CVE, których zakres CPE obejmuje wersję: `cveId`, `severity`, `cvssScore`, `kev`, `cpe`, `range`; zawsze do sprawdzenia, nigdy znalezisko) i `cvesTotal` |
| `GET /eol` | `q` | `{items:[{product,label,category,cycles:[EolRow]}]}` (do 50 produktów) |
| `GET /kev` | `q, ransomware, limit, offset` | [Page] of [KevRow] + `epss` |
| `GET /stats` | | [Stats] |
| `GET /rules` | | `{items:[ConfigRuleInfo]}` |
| `GET /saved-queries` · `POST /saved-queries` `{name,query}` · `DELETE /saved-queries/:id` | | zapisane zapytania eksploratora |

## Źródła, dziennik, samokontrola

| Metoda i ścieżka | Parametry | Odpowiedź |
|---|---|---|
| `GET /feeds` | | `{items:[FeedInfo], busy:boolean, cache:{dir,bytes,files,maxBytes}}`. Odrzucone źródło ma w `errorCode` jeden z kodów opisanych niżej (bezpiecznik, cache); stare dane zostają. `FeedInfo.touchedTruncated`: ostatni przebieg, który zmienił dane, dotknął więcej wpisów niż limit listy (niżej, „Lista zmienionych wpisów”). |
| `POST /feeds/update` | `{feedId?, force?, acceptShrink?}` | `202 {started:true}`; postęp przez SSE. `acceptShrink: true` wymaga `feedId` (`400 request.invalid`) i przepuszcza ten jeden przebieg przez bezpiecznik masowego zniknięcia (U-24): to decyzja człowieka o jednym nazwanym źródle (panel albo CLI `czujka update <źródło> --accept-shrink --yes`, który najpierw pokazuje powód). Nie dotyczy aktualizacji wszystkich źródeł, a `force` bezpiecznika nie omija. Przyjęcie zostawia zdarzenie `feed.shrink_accepted` (`security`, `warn`) i zaczyna okno 30 dni od nowa. Narzędzi MCP do tego nie ma. Wpis `feeds.update_requested` (`admin`) niesie `acceptShrink`. |
| `PATCH /feeds/:id` | `{enabled}` | [FeedInfo]. Źródła opcjonalne (`nvd`, `cvelist`, Debian, Ubuntu, EUVD) włącza tylko człowiek; CLI: `czujka update <źródło> --enable` (bez `--enable` wyłączone źródło daje kod użycia i podpowiedź). |
| `POST /feeds/cache/clean` | `{all?}` | `{removedFiles,freedBytes}` |
| `GET /db/snapshots` | | `{dir, bytes, keep, maxBytes, maxAgeDays, items:[{id, createdAt, feeds, rows, bytes, applicable}]}`: migawki danych publicznych, najnowsza pierwsza (niżej, „Migawki i cofnięcie aktualizacji”). |
| `POST /db/rollback` | `{confirm:true}` | `200 {snapshotId, createdAt, feeds, restoredRows, advisories, durationMs}`. Bez `confirm: true` `400 request.invalid`. `409 feeds.busy` w czasie pobierania, `409 db.no_snapshot`, gdy żadna migawka nie pasuje do obecnych danych, `409 db.snapshot_incompatible` (inna wersja schematu), `409 db.snapshot_damaged`. Decyzja człowieka: sesja panelu albo CLI `czujka db rollback --yes`; narzędzia MCP nie ma. |
| `GET /sources` | | `{items:[SourceInfo]}` |
| `GET /events` | `kind, limit, beforeId` | `{items:[EventRow]}` |
| `GET /notifications` | `unread, limit` | `{items:[NotificationRow]}` |
| `POST /notifications/read` | `{ids?}` (brak = wszystkie) | `204` |
| `GET /selfcheck` | | [SelfCheckReport] albo `{status:"never"}` |
| `POST /selfcheck/run` | | [SelfCheckReport] |
| `GET /settings` · `PATCH /settings` | częściowy obiekt [Settings] | [Settings]. Zmiana osłabiająca ochronę (`mcp.requireToken` z `true` na `false`; `cache.dir` ustawiony na folder inny niż obecny) wymaga tokenu Bearer; sesja panelu dostaje `403 settings.token_required` z `data:{keys}` (N-06, T-07). Powrót `cache.dir` do `""` (folder domyślny) sesja może zrobić. Bieżąca wartość `cache.dir` odesłana bez zmiany (panel zapisuje cały formularz) jest pomijana: nic nie jest ponownie rozwiązywane ani zapisywane (U-11). Reguła folderu (U-11): `cache.dir` przyjmowany jest tylko jako folder, który Czujka teraz tworzy, folder pusty albo folder, który Czujka wcześniej utworzyła lub przyjęła (jego prawdziwa ścieżka jest na liście `data/cache-dirs.json` w katalogu danych, nie w samym folderze cache). Każdy inny istniejący i niepusty folder: `not_empty`, bez żadnej zmiany praw. Przed jakąkolwiek zmianą praw demon przegląda bez podążania za dowiązaniami wpisy Czujki (folder `feeds` i w nim pliki o własnych nazwach, najwyżej 2000): dowiązanie lub punkt połączenia w korzeniu albo w `feeds`, nazwa z kropką lub spacją na końcu, przekroczony limit, obcy właściciel albo cudze prawo zapisu na wpisie Czujki, a na Windows także obcy folder, dają `insecure`. Obce pliki nie są otwierane ani liczone: odpowiedź się nie zmienia, a ich lista trafia do zdarzenia `security` `daemon.cache_foreign` (`data:{paths, count, source}`). Dopiero potem folder jest utwardzany jak katalog danych i czytany ponownie. Ścieżka z segmentem kończącym się kropką lub spacją (Windows): `path_invalid`. Na POSIX każdy folder nad cache musi należeć do użytkownika albo roota i nie być zapisywalny dla innych bez bitu sticky. Przy niepowodzeniu nic nie jest zapisywane: `400 settings.cache_dir_refused` z `data:{field:"cache.dir", reason}` (`not_local`, `path_invalid`, `not_directory`, `not_empty`, `create_failed`, `harden_failed`, `insecure`) i zdarzenie `security` `settings.cache_dir_refused`. Zapisywana jest prawdziwa ścieżka folderu. Przy starcie demon robi to samo z `cache.dir` i `CZUJKA_CACHE`; folder, który nie przechodzi, nie jest używany (folder domyślny w katalogu danych, `GET /settings` pokazuje wtedy `""`) i zostaje zdarzenie `security` `daemon.cache_rejected` z `data:{reason, errors, paths, source}`. CLI: `czujka settings get [klucz]`, `czujka settings set <klucz> <wartość>`. `selfcheck.everyHours` najwyżej 168. Przegląd pozostałych kluczy: `src/http/routes.ts`, `weakeningSettings`. |
| `GET /mcp/describe` | | wynik `McpModule.describe()` (mapa MCP w panelu) |
| `GET /clients` | | `{items:[AgentClient]}` |
| `POST /clients/:id/connect` | `{transport?, withInstructions?}` | `{files,backups,warnings}`. Wpis HTTP niesie token: plik dostaje prawa tylko dla właściciela (0600 na POSIX, także kopie zapasowe), a `warnings` zawiera `{code:"client.token_in_config", file}`. Klient bez zapisu do pliku: `409 client.manual` z `data:{id, reason, file, snippet}` (fragment do wklejenia przez użytkownika). Sesja panelu nigdy nie dostaje tokenu (U-02): `transport:"http"` z sesji dla klienta „manual” daje `409 client.manual` z fragmentem, w którym zamiast tokenu stoi `<CZUJKA_TOKEN>`, plus `data.tokenPlaceholder:"<CZUJKA_TOKEN>"` i `data.command:"czujka connect <id> --http"`; dla klienta z zapisem do pliku `403 client.token_required` z `data:{id, transport:"http", command:"czujka connect <id> --http"}` i żaden plik nie jest ruszany. Wpis HTTP z prawdziwym tokenem zapisuje tylko posiadacz tokenu (CLI). `transport:"stdio"` z sesji działa jak dotąd. |
| `POST /clients/:id/disconnect` | | `{files, removedBackups}`: kasuje też nasze kopie zapasowe, które wciąż zawierają token. |
| `GET /service` · `POST /service/install` · `POST /service/uninstall` | | stan autostartu |

## Strumień zdarzeń

`GET /api/v1/stream?ticket=<bilet>` (panel, bilet z `POST /api/v1/stream/ticket`) albo `GET /api/v1/stream` z tokenem Bearer: `text/event-stream`. Każde zdarzenie magistrali (`src/core/bus.ts`) jako `event: <nazwa>` i `data: <JSON>`. Co 25 s komentarz `: ping`. Strumień żyje tak długo jak poświadczenie, które go otworzyło (T-02): przed każdym zdarzeniem i przy każdym pingu demon sprawdza, czy sesja nadal jest ważna (bez przedłużania jej) albo czy token nie został zmieniony; jeśli nie, zamyka strumień. Rotacja tokenu zamyka od razu wszystkie strumienie, wylogowanie strumienie tej sesji; wygaśnięcie sesji (12 h bez ruchu, 7 dni) zamyka strumień najpóźniej przy następnym pingu i żadne zdarzenie nie wychodzi po nim. Panel po zamknięciu strumienia pobiera nowy bilet; `401` oznacza, że trzeba się zalogować ponownie. Panel po zdarzeniu odświeża tylko to, czego ono dotyczy. Najwyżej 20 strumieni razem i 4 na sesję albo token: piąty zamyka najstarszy tej samej sesji. Pełna pula nie odmawia nowemu poświadczeniu: zamykany jest najstarszy strumień właściciela, który ma ich najwięcej (U-17); `429 stream.limit` zostaje tylko jako twardy sufit, praktycznie nieosiągalny. Zdarzenia wysyłane sesji panelu przechodzą przez filtr tokenu (U-02).

Postęp skanu, `event: scan.progress`:

```json
{ "projectId": "prj_…", "phase": "files", "done": 12, "total": 40, "percent": 24 }
```

- `phase`: `walk` (szukanie plików; `done` 0, `total` null), `files` (czytanie; `done` plików przeczytanych z `total`), `match` (porównanie z bazą; `done` składników z `total`), `store` (zapis; `done` 0 albo 1 z `total` 1). Fazy idą w tej kolejności; skan systemu i ekosystemu nie ma `walk` ani `files`.
- `percent`: cały skan, liczba całkowita 0..100, nie maleje: `walk` 0..5, `files` 5..70, `match` 70..95, `store` 95..100.
- Dławienie: najwyżej 4 zdarzenia na sekundę w jednej fazie (odstęp 250 ms, kroki pomiędzy przepadają). Zmiana fazy i ostatni krok (`store`, `done` 1, `percent` 100) wychodzą zawsze; ostatni krok przychodzi tuż przed `scan.finished`. Nieudany skan kończy się samym `scan.finished` ze `status: "error"`.
- Panel pokazuje pasek z procentem i krokiem („czytam pliki: 12 z 40 · 24%”) w widoku projektu.

## MCP

`POST /mcp`: patrz `docs/MCP.md`. `GET` i `DELETE` zwracają `405` z `Allow: POST`.

- **Limit wywołań (S-18).** 1200 wywołań narzędzi na minutę na klucz `<principal>|<adres połączenia>` (principal: `token` albo `anonymous` przy `mcp.requireToken=false`; adres z `requestIP`, dla stdio: `stdio`), 2400 razem. Nazwa klienta (`clientInfo.name`) nie jest częścią klucza: zmiana nazwy nie daje nowej puli. Przekroczenie: wynik `isError` z `_meta["czujka/errorCode"] = "mcp.rate_limited"`. W dzienniku (rodzaj `mcp`) odrzucenia to jeden wiersz `mcp.rate_limited` na klienta na minutę, z licznikiem (U-25), nie wiersz na wywołanie.
- **Kody błędów narzędzi** w `_meta["czujka/errorCode"]` wyniku `isError`: `tool.usage`, `tool.invalid_arguments`, `mcp.rate_limited`, `guidelines.invalid`, `guidelines.weakening_refused` (agent próbował osłabić bramkę: `exposure`, `criticality`, `blockAt`, `minSeverity`, `exclude`, `disabledRules`, `relaxDevDependencies`, `ecosystems`, `gateExemptEcosystems`), `risk.needs_human` (pakiet złośliwy, P1, reguła konfiguracji), `risk.too_many` (więcej niż 5 na projekt w 24 h), `risk.reason_too_short` (powód krótszy niż 20 znaków), `risk.not_found`, `risk.until_invalid`, `project.path_forbidden` i `project.path_contains_home` (`scan_project` na korzeniu dysku, katalogu domowym albo folderze, który go zawiera).
- **Bramka w odpowiedziach MCP (N-19).** `scan_project` i `project_status` mają `blockReasons` w `outputSchema`: kody silnika (`findings`, `scan.incomplete`, `scan.failed`, `data.missing`, `source.vanished`) i kody MCP: `project.enclosing` (zablokowany projekt obejmujący folder), `project.nested` (zablokowany projekt w środku folderu), `project.nested_stale` i `project.enclosing_stale` (taki projekt mógł się zmienić od swojego skanu: pliki, które czytał, albo foldery z nimi zmienione później, skan starszy niż skan folderu nadrzędnego, nigdy nie skanowany), `project.stale` (stan projektu, o który pytano, może różnić się od plików; zawsze po restarcie demona i dla folderu niezarejestrowanego wewnątrz projektu) i `project.nested_limit` (obejmujący projekt ma już 16 projektów w środku: folder nie jest skanowany ani rejestrowany). Folder wewnątrz zarejestrowanego projektu jest zawsze skanowany jako własny projekt z ustawieniami projektu nadrzędnego, a odpowiedź to najsurowsza z bramek (U-01, N-03). Projekt założony przez agenta, którego folder zniknął, jest usuwany (zdarzenie `project.pruned`). Projekt agenta, którego ustawienia zmienił człowiek (panel, CLI), staje się projektem człowieka (`createdBy` aktora, zdarzenie `project.adopted`) i nie jest usuwany, gdy jego folder zniknie (V-01): jego nieudany skan zamyka bramkę do decyzji człowieka. Kopia robocza gita i klon z tym samym `origin` dziedziczą ustawienia projektu głównego (U-07). `name` w `scan_project` działa tylko przy rejestracji (U-18). T-01: `scan_project` na folderze, który zawiera zarejestrowane projekty, skanuje je ponownie w tym samym wywołaniu (najwyżej 16, każdy z własnymi ustawieniami); bramka odpowiedzi to najsurowsza z własnej i ich bram. Nowy projekt nadrzędny rejestrowany przez agenta dostaje najsurowsze ustawienia projektów w środku (`exposure`, `criticality`, `blockAt`, `relaxDevDependencies:false`, suma `ecosystems`). `project_status` nie skanuje i odpowiada PASS tylko ze stanu, który umie pokazać jako świeży (ostatni skan w tym uruchomieniu demona, pełne listy do 5000 folderów i 5000 plików, nic niezmienione); inaczej `project.stale` i pole `stale: true` (U-06). Projekt w środku, który mógł się zmienić, zamyka odpowiedź z `project.nested_stale`. W `related` każdy wpis ma też `stale`. Zasób `czujka://projects` ma to samo pole. Odmowy ścieżki w `scan_project`: `project.path_forbidden` (korzeń dysku, katalog domowy) i `project.path_contains_home` (folder nad katalogiem domowym).
- **Tekst z repozytorium (T-06).** Nazwy projektów, ścieżki, nazwy plików i paczek, wersje oraz identyfikatory wpisane przez agenta trafiają do zdań serwera i do `structuredContent` gołe tylko jako krótki token: najwyżej 4 słowa (słowa rozdziela też `-`, `_`, `.`, `/`), najwyżej 40 znaków między ukośnikami, 120 razem, alfabet danego pola; wersja: najwyżej 4 słowa z liter. Wszystko dłuższe idzie w `<untrusted_advisory_text>`. `data.changed` w `set_guidelines` niesie teraz kody (`accept_risk` i nazwy pól), a nie zdania. Od rundy 4 (U-14, U-15): krótki token to wyłącznie drukowalne ASCII, a słowa liczą się według granic camelCase, cyfr i znaków spoza `[A-Za-z0-9]`; identyfikator wpisu jest gołym tekstem tylko w znanym kształcie (`GHSA-xxxx-xxxx-xxxx`, `CVE-RRRR-N` i podobne), wektor CVSS tylko zgodny z gramatyką, reszta idzie w ogranicznikach.
- **`check_config` (U-26).** Odpowiedź ma `complete` i `crashedRules`: reguła, która się wysypała, daje `INCOMPLETE (rule.crashed)` i `complete:false`, nie „brak uwag”. `rule.crashed` w ostrzeżeniach skanu zamyka bramkę jak skan niepełny.

## Kody i zdarzenia dodane w rundzie 4

Kody błędów HTTP:

| Kod | Status | Kiedy |
|---|---|---|
| `client.token_required` | 403 | Sesja panelu prosi o wpis HTTP klienta, który Czujka zapisuje do pliku. `data:{id, transport:"http", command}`. Plik nie jest ruszany. |
| `scan.confirm_human_only` | 403 | Aktor agenta próbuje potwierdzić zniknięcie pliku (`confirmVanished`). |
| `settings.cache_dir_refused` | 400 | `cache.dir` odrzucony. `data.reason`: `not_local`, `path_invalid`, `not_directory`, `not_empty`, `create_failed`, `harden_failed`, `insecure`. |
| `path.not_local` | 400 | Dysk nieznany (`drive_unknown`), bez katalogu głównego (`drive_missing`) albo typ nieodczytany (`drive_type_unreadable`), oraz udział i urządzenia. |
| `path.invalid` | 400 | Segment ścieżki z kropką lub spacją na końcu: `reason: "trailing_dot_or_space"`. |
| `daemon.home_not_local` | brak (start demona) | Katalog danych (`CZUJKA_HOME`, `--home`) nie jest lokalny: demon nie startuje. `data.reason` niesie powód ścieżki. |
| `stream.limit` | 429 | Twardy sufit strumieni. Pełna pula najpierw usuwa najstarszy strumień właściciela, który ma ich najwięcej, więc ten kod jest praktycznie nieosiągalny. |

Kody błędów źródła (`FeedInfo.errorCode`, `errorDetail`; stare dane zostają, powiadomienie na poziomie alarmu):

| Kod | Szczegóły | Kiedy |
|---|---|---|
| `feed.mass_drop` | `{previous, next, lost}` | W jednym przebiegu znika ponad 30% aktywnych identyfikatorów (co najmniej 10). |
| `feed.mass_drop_30d` | `{peak, next, lost30, days}` | Strata ponad 30% szczytu z 30 dni albo suma utraconych identyfikatorów ponad 30% szczytu. |
| `feed.mass_withdrawn` | `{withdrawn, before, limit}` | Ponad 5% (co najmniej 20) zostaje wycofanych albo opróżnionych w jednym przebiegu. |
| `feed.cache_tampered` | `{file}` | Skrót SHA-256 pliku z cache różni się od zapisanego przy pobraniu (przed importem i przy odpowiedzi 304). Plik jest usuwany. |
| `feed.cache_insecure` | `{paths}` | Folder cache poza katalogiem danych nie przechodzi ponownej kontroli przed pobraniem (wynik kontroli ważny 10 minut). |

Zdarzenia dziennika (`GET /events`), nowe albo rozszerzone w rundzie 4:

| Rodzaj | Kod | Opis |
|---|---|---|
| `security` | `security.token_redacted`, `security.credential_expired` | Zamiana tokenu w odpowiedzi dla sesji; poświadczenie, które wygasło w trakcie odczytu ciała. |
| `security` | `daemon.cache_insecure`, `daemon.drive_type_unavailable` | Folder cache nie przeszedł kontroli przed pobraniem; brak odczytu typu dysku (przy starcie demona). |
| `security` | `feed.shrink_accepted`, `feed.cache_tampered`, `source.vanished` | Człowiek przyjął spadek źródła; zmieniony plik cache; zniknął plik z otwartymi znaleziskami. |
| `feed` | `feed.updated`, `feed.records_gone` | `feed.updated` ma pola `active`, `lost` i `acceptedShrink`. `feed.records_gone` wymienia próbkę wpisów, które zniknęły albo zostały wycofane. |
| `admin` | `finding.fixed`, `source.vanished_confirmed`, `project.pruned`, `project.adopted` | Zamknięcie znalezisk z powodem (`version.changed`, `package.removed`, `source.vanished`, `config.resolved`, `advisory.changed`, od schematu 5 także `advisory.withdrawn`); potwierdzenie przez człowieka; usunięcie projektu agenta bez folderu; projekt agenta przejęty przez człowieka (`data:{projectId, from}`). |
| `mcp` | `mcp.rate_limited` | Jeden wiersz na klienta na minutę. |

Dziennik jest przycinany kubełkami: zwykłe rodzaje do 50 000 wierszy i 90 dni na rodzaj, `admin` i `security` do 50 000 wierszy i 400 dni na kubełek autora (agent MCP albo inny) i poziomu (U-25).

## Wycofane przez źródło (schemat 5)

Wpis, który zniknął ze wszystkich źródeł, które go niosły (także po przyjętym spadku, `acceptShrink`), zostawia nagrobek w tabeli `advisory_tombstone`: `id`, `source`, `feed_id`, `vanished_at` (ms), ostatnie `summary` (do 500 znaków), `aliases` i `packages` (JSON, `[{ecosystem,name}]`, do 200). Wpis z polem OSV `withdrawn` zostaje w bazie i jest oznaczony kolumną `advisory.withdrawn`; nagrobka nie dostaje. Nagrobki starsze niż 400 dni i ponad 50 000 najstarszych są usuwane przy kolejnym usunięciu wpisu. Tabela należy do danych publicznych (`PUBLIC_TABLES`).

- **Zamknięcie.** Znalezisko podatności albo złośliwej paczki, którego wszystkie wpisy (`evidence.advisories`) są wycofane albo mają nagrobek, zamyka się jako `fixed` z `fixReason: "advisory.withdrawn"` i `withdrawnAt` (najpóźniejszy czas wycofania albo zniknięcia). Przy skanie tylko wtedy, gdy składnik nadal jest w tej samej wersji; zmiana wersji albo usunięcie paczki daje powód skanu (`version.changed`, `package.removed`, …). Zdarzenie `finding.fixed` ma ten powód w `reasons`.
- **Pola znaleziska** [Finding]: `fixReason` (kod powodu zamknięcia, `null` dla otwartych i zamkniętych przed schematem 5) i `withdrawnAt` (ms albo `null`). MCP (`list_findings`, `project_status`): `fixReason` i `withdrawnAt` jako data `RRRR-MM-DD`; linia tekstu mówi `fixed: withdrawn by source <data>`.
- **Panel.** Karta znaleziska pokazuje znacznik „wycofane przez źródło <data>” / „withdrawn by source <date>” i zamiast „Co zrobić” zdanie, że w projekcie nic nie trzeba zmieniać. Widok projektu ma sekcję „Wycofane przez źródło (n)” (najnowsze 50).
- **Powrót wpisu.** Import, który znowu zapisuje wpis, usuwa nagrobek; następne dopasowanie otwiera znalezisko jak każdą regresję (nowy termin).
- **Zawężone dopasowanie.** Usunięty wpis nie ma już wierszy `affected`; jego paczki zawężone dopasowanie po aktualizacji źródła bierze z nagrobka (wcześniej znaleziska takiego wpisu zostawały otwarte do pełnego dopasowania).
- **Statystyki.** `fixedLast30d` i mediana czasu naprawy nie liczą zamknięć `advisory.withdrawn`.

## Migawki i cofnięcie aktualizacji

Przed partią aktualizacji źródeł (jedno `update`, „aktualizuj wszystko” albo kilka zleceń w kolejce razem) Czujka otwiera dziennik cofania: tymczasowe wyzwalacze zapisują do osobnego pliku SQLite pierwszy stary obraz każdego wiersza danych publicznych, który partia zmienia, i klucz każdego dodanego. EPSS podmienia całą tabelę, więc jej poprzednia wersja jest kopiowana raz, porcjami, przed przebiegiem EPSS. Partia, w której żadne źródło nie zmieniło danych (`outcome` inne niż `updated`), nie zostawia pliku. Pierwszy import (żadne źródło nie miało jeszcze sukcesu) też nie.

- Pliki: `<dane>/snapshots/undo-<ms>-<hex>.db`, najnowsze 2, każdy najwyżej 256 MB (partia, która potrzebowałaby więcej, zostaje bez migawki: zdarzenie `db.snapshot_skipped`, `reason: "too_big"`), najdłużej 30 dni. Sprzątanie przy starcie, po każdej partii i co godzinę; usuwa tylko pliki o tej nazwie (także `*.part` po przerwanej partii).
- Łańcuch: `meta.data.version` zmienia się z każdą zapisaną partią. Migawka pasuje (`applicable`), gdy dane są dokładnie w stanie, który zostawiła jej partia. Cofnięcie przywraca stan sprzed partii i usuwa plik, więc następne cofnięcie sięga partii wcześniejszej.
- Cofnięcie: najpierw EPSS (ta sama podmiana tabeli co import), potem w jednej transakcji: usunięcie wierszy dodanych i zmienionych, wstawienie starych obrazów (`affected` z tym samym `rowid`), przebudowa wierszy indeksu pełnotekstowego dotkniętych wpisów, `feed_state` (sumy, etag, kursor, stan) z powrotem, bez zmiany `enabled` i `enabled_by`; `next_due_at` co najmniej za 24 h, żeby planista nie pobrał od razu tych samych danych (`czujka update --force` pobiera wcześniej). Potem ponowne dopasowanie wszystkich projektów.
- Tabele prywatne (projekty, składniki, znaleziska, ustawienia, dziennik, zlecenia) nie trafiają do migawki i cofnięcie ich nie zmienia; zmieniają się tylko przez ponowne dopasowanie.
- Zdarzenia: `db.snapshot_taken` (`feed`: `feeds`, `rows`, `bytes`), `db.snapshot_skipped` (`feed`, `warn`), `db.rollback_requested` i `db.rolled_back` (`admin`, aktor `panel` albo `cli`). Magistrala i SSE: `db.restored` z wynikiem cofnięcia.
- CLI: `czujka db snapshots` (lista, rozmiar, folder; `--json`), `czujka db rollback` (pokazuje, co przywróci, kod 1) i `czujka db rollback --yes` (przywraca).

## Lista zmienionych wpisów (`touchedTruncated`)

Wynik przebiegu źródła (`FeedUpdateResult`, zdarzenie magistrali i SSE `feed.finished`) niesie `touchedAdvisories`: identyfikatory wpisów nowych, zmienionych i usuniętych w tym przebiegu, najwyżej 5000 (`TOUCHED_CAP`), oraz `touchedTruncated: boolean`. `true` znaczy, że wpisów było więcej i lista jest ucięta. Kto zawęża pracę do tej listy, musi wtedy wziąć całość: silnik dopasowuje ponownie wszystkie projekty (wcześniej zawężał do uciętej listy i pomijał paczki wpisów spoza niej). Przebieg pominięty albo błędny ma `touchedAdvisories: []` i `touchedTruncated: false`.

- `GET /feeds`: `FeedInfo.touchedTruncated` mówi to samo o ostatnim przebiegu, który zmienił dane (przebieg bez zmian go nie kasuje; `false` dla źródeł sprzed tego pola).
- Dziennik: `feed.updated` ma przy uciętej liście `touchedTruncated: true` i `touched` (długość listy).
- CLI `czujka update`: pod tabelą linia „{źródło}: zmieniło się ponad 5000 wpisów, więc projekty zostały dopasowane od nowa w całości.” dla źródeł, których przebieg w tej aktualizacji był ucięty; `--json` dodaje `touchedTruncated: [id źródła]`, a każdy element `items` ma pole z `FeedInfo`.

## Opcjonalne źródła NVD i lista CVE (schemat 7)

Migracja 7 dodaje tabele publiczne `cve_info` (klucz `cve_id` + `feed_id`: stan, daty, CVSS 3.x i 4.0 z wektorami, `cwe`, pierwsze zdanie opisu) i `cve_cpe` (zakresy CPE z NVD). Obie są w `PUBLIC_TABLES` i w migawce cofania. Źródła `nvd` (sourceId `nvd`) i `cvelist` (sourceId `cve`) są domyślnie wyłączone, `auto: false`. Kody błędów: `feed.hash_mismatch` (skrót z `.meta` NVD albo `digest` GitHuba), `feed.too_large`, `feed.too_many_records`, `feed.bad_format` (np. `totalResults` niezgodne z liczbą rekordów), `feed.invalid_records`, bezpiecznik `feed.mass_drop*`. MCP: `get_advisory` ma `cveData` i `enriched` (oraz linię tekstu o uzupełnieniu), `check_technology` ma `cves` i `cvesTotal`. Opis działania: `docs/ARCHITEKTURA.md` §5.2 pkt 9 i §5.3.
