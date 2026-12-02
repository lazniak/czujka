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
| `GET /overview` | | [Overview] |
| `GET /projects` | | `{items:[ProjectStatus]}` |
| `POST /projects` | [ProjectInput] (`path` wymagany dla `kind:"repo"`) | [Project] `201`. Odmowy ścieżki: `400 project.path_not_absolute`, `project.path_not_found`, `project.path_not_dir`, `path.not_local`, `project.path_forbidden` (korzeń dysku albo sam katalog domowy), `project.path_contains_home` (folder, który zawiera katalog domowy, np. `C:\Users`, `/home`; T-08). To samo przy zmianie `path` w `PATCH`. |
| `GET /projects/:id` | | [ProjectStatus]. Pole `stale`: `true`, gdy zapisany stan może różnić się od plików (skan sprzed restartu demona, zmieniony plik albo folder, który skan czytał, przekroczony limit list). Wypełnia je tylko ta trasa, w liście `GET /projects` go nie ma. Panel może je pokazać, agent dostaje wtedy zamkniętą bramkę `project.stale` (U-06). |
| `PATCH /projects/:id` | [ProjectInput] częściowo | [Project] |
| `DELETE /projects/:id` | | `204` |
| `POST /projects/:id/scan` | `{confirmVanished?}` | [ScanSummary] (czeka na koniec skanu). `confirmVanished: true` to decyzja człowieka (panel, CLI `czujka scan --confirm-vanished`): potwierdza, że pliki z ostrzeżeń `source.vanished` zniknęły na stałe. Ich składniki są odrzucane, a znaleziska zamykane z powodem `source.vanished` (zdarzenie `source.vanished_confirmed`, `admin`, `warn`). Bez niego plik, który zniknął, zostawia znaleziska otwarte, a bramkę zamkniętą (powód `source.vanished`, ostrzeżenie z liczbą znalezisk w `detail`; zdarzenie `source.vanished`, `security`). Silnik odmawia potwierdzenia aktorowi agenta: `403 scan.confirm_human_only`. Inne pola w ciele: `400 request.invalid`. |
| `PUT /projects/:id/guidelines` | [Guidelines] (także `gateExemptEcosystems`: ekosystemy, dla których brak danych nie zamyka bramki; ustawia tylko człowiek, MCP może je wyłącznie usuwać) | [Project] |
| `POST /projects/:id/ignores` | `{id,package?,reason,until}` | [Project] |
| `DELETE /projects/:id/ignores/:ruleId` | | [Project] |
| `GET /projects/:id/components` | `q, ecosystem, limit, offset` | [Page] składników z licznikiem znalezisk |
| `GET /projects/:id/sbom` | | CycloneDX 1.6 JSON (`Content-Disposition: attachment`) |
| `POST /system/scan` | | [ScanSummary] projektu typu `system` |
| `GET /fs/dirs?path=` | pusta ścieżka = dyski albo katalog domowy | `{path, parent, dirs:[{name, path, isRepo}]}`. Tylko nazwy folderów, nigdy plików. Tylko dyski lokalne (w Windows stałe, typ z `GetDriveTypeW`); ścieżki UNC i urządzeń (`\\host\…`, `//host/…`, `\\?\…`, `\\.\…`): `400 fs.not_local` (S-13). To samo dotyczy `path` projektu i `cache.dir` (`400 request.invalid`, `reason: "local_path_expected"`). Każda ścieżka z zewnątrz (ten parametr, `path` projektu w `POST`/`PATCH /projects`, `cache.dir`, `czujka scan`) przechodzi przez `resolveLocalPath`, zanim system plików cokolwiek otworzy: dysk zmapowany na udział (typ dysku) i dowiązanie albo punkt połączenia prowadzący na udział dają `400 fs.not_local` (przeglądarka) albo `400 path.not_local` (projekt), bez kontaktu z udziałem (T-08). Dysk o typie nieznanym (`GetDriveTypeW` = 0) albo bez katalogu głównego (1) też nie jest lokalny: `path.not_local` z `reason` `drive_unknown` albo `drive_missing`; pojedynczy nieudany odczyt typu: `drive_type_unreadable` (U-16). Gdy typu dysku nie da się czytać wcale (brak `bun:ffi`), ścieżki działają dalej, ale demon zapisuje przy starcie zdarzenie `security` `daemon.drive_type_unavailable`, a samokontrola `paths.drive_type` daje `warn` z `data:{reason:"drive_type_unavailable"}` (dysk zmapowany na udział nie byłby wtedy rozpoznany). Wpis `.git` (znacznik `isRepo`) jest czytany przez `lstat`, bez podążania za dowiązaniem. Segment ścieżki kończący się kropką lub spacją (Windows): `400 path.invalid` z `reason:"trailing_dot_or_space"`. Katalog danych (`CZUJKA_HOME`, `--home`) przechodzi tę samą kontrolę przy starcie demona; inaczej `daemon.home_not_local`. |

## Znaleziska

| Metoda i ścieżka | Parametry | Odpowiedź |
|---|---|---|
| `GET /findings` | `project, status (lista po przecinku), priority, kind, q, overdue, sort, limit, offset` | [Page] of [Finding] |
| `GET /findings/:id` | | [Finding] + `advisory` [AdvisoryDetail] albo `rule` [ConfigRuleInfo] albo `eol` [EolRow] |
| `PATCH /findings/:id` | `{status:"acknowledged"|"ignored"|"open", reason?, until?}`. `ignored` wymaga `reason` i `until`. `fixed` jest zabronione (nadaje je skan). | [Finding] |

## Baza publiczna (eksplorator)

| Metoda i ścieżka | Parametry | Odpowiedź |
|---|---|---|
| `GET /advisories` | pola [AdvisorySearch]; listy po przecinku | [Page] of [AdvisoryListItem] |
| `GET /advisories/:id` | identyfikator albo alias (`CVE-…`) | [AdvisoryDetail], `404 advisory.not_found` |
| `GET /packages/:ecosystem/:name` | nazwa zakodowana w URL (także `@scope/x`) | wynik `packageHistory()` |
| `POST /check` | `{packages:[PackageQuery]}` (do 500) | `{items:[PackageCheck]}` |
| `GET /tech` | `name, version` | [TechCheck] |
| `GET /eol` | `q` | `{items:[{product,label,category,cycles:[EolRow]}]}` (do 50 produktów) |
| `GET /kev` | `q, ransomware, limit, offset` | [Page] of [KevRow] + `epss` |
| `GET /stats` | | [Stats] |
| `GET /rules` | | `{items:[ConfigRuleInfo]}` |
| `GET /saved-queries` · `POST /saved-queries` `{name,query}` · `DELETE /saved-queries/:id` | | zapisane zapytania eksploratora |

## Źródła, dziennik, samokontrola

| Metoda i ścieżka | Parametry | Odpowiedź |
|---|---|---|
| `GET /feeds` | | `{items:[FeedInfo], busy:boolean, cache:{dir,bytes,files,maxBytes}}`. Odrzucone źródło ma w `errorCode` jeden z kodów opisanych niżej (bezpiecznik, cache); stare dane zostają. |
| `POST /feeds/update` | `{feedId?, force?, acceptShrink?}` | `202 {started:true}`; postęp przez SSE. `acceptShrink: true` wymaga `feedId` (`400 request.invalid`) i przepuszcza ten jeden przebieg przez bezpiecznik masowego zniknięcia (U-24): to decyzja człowieka o jednym nazwanym źródle (panel albo CLI `czujka update <źródło> --accept-shrink --yes`, który najpierw pokazuje powód). Nie dotyczy aktualizacji wszystkich źródeł, a `force` bezpiecznika nie omija. Przyjęcie zostawia zdarzenie `feed.shrink_accepted` (`security`, `warn`) i zaczyna okno 30 dni od nowa. Narzędzi MCP do tego nie ma. Wpis `feeds.update_requested` (`admin`) niesie `acceptShrink`. |
| `PATCH /feeds/:id` | `{enabled}` | [FeedInfo] |
| `POST /feeds/cache/clean` | `{all?}` | `{removedFiles,freedBytes}` |
| `GET /sources` | | `{items:[SourceInfo]}` |
| `GET /events` | `kind, limit, beforeId` | `{items:[EventRow]}` |
| `GET /notifications` | `unread, limit` | `{items:[NotificationRow]}` |
| `POST /notifications/read` | `{ids?}` (brak = wszystkie) | `204` |
| `GET /selfcheck` | | [SelfCheckReport] albo `{status:"never"}` |
| `POST /selfcheck/run` | | [SelfCheckReport] |
| `GET /settings` · `PATCH /settings` | częściowy obiekt [Settings] | [Settings]. Zmiana osłabiająca ochronę (`mcp.requireToken` z `true` na `false`; `cache.dir` ustawiony na folder inny niż obecny) wymaga tokenu Bearer; sesja panelu dostaje `403 settings.token_required` z `data:{keys}` (N-06, T-07). Powrót `cache.dir` do `""` (folder domyślny) sesja może zrobić. Bieżąca wartość `cache.dir` odesłana bez zmiany (panel zapisuje cały formularz) jest pomijana: nic nie jest ponownie rozwiązywane ani zapisywane (U-11). Reguła folderu (U-11): `cache.dir` przyjmowany jest tylko jako folder, który Czujka teraz tworzy, folder pusty albo folder, który Czujka wcześniej utworzyła lub przyjęła (jego prawdziwa ścieżka jest na liście `data/cache-dirs.json` w katalogu danych, nie w samym folderze cache). Każdy inny istniejący i niepusty folder: `not_empty`, bez żadnej zmiany praw. Przed jakąkolwiek zmianą praw demon przegląda zawartość bez podążania za dowiązaniami (najwyżej 2000 wpisów): dowiązanie, punkt połączenia, nazwa z kropką lub spacją na końcu, przekroczony limit, obcy właściciel albo cudze prawo zapisu na którymkolwiek wpisie dają `insecure`; dopiero potem folder jest utwardzany jak katalog danych i czytany ponownie rekurencyjnie. Ścieżka z segmentem kończącym się kropką lub spacją (Windows): `path_invalid`. Na POSIX każdy folder nad cache musi należeć do użytkownika albo roota i nie być zapisywalny dla innych bez bitu sticky. Przy niepowodzeniu nic nie jest zapisywane: `400 settings.cache_dir_refused` z `data:{field:"cache.dir", reason}` (`not_local`, `path_invalid`, `not_directory`, `not_empty`, `create_failed`, `harden_failed`, `insecure`) i zdarzenie `security` `settings.cache_dir_refused`. Zapisywana jest prawdziwa ścieżka folderu. Przy starcie demon robi to samo z `cache.dir` i `CZUJKA_CACHE`; folder, który nie przechodzi, nie jest używany (folder domyślny w katalogu danych, `GET /settings` pokazuje wtedy `""`) i zostaje zdarzenie `security` `daemon.cache_rejected` z `data:{reason, errors, paths, source}`. CLI: `czujka settings get [klucz]`, `czujka settings set <klucz> <wartość>`. `selfcheck.everyHours` najwyżej 168. Przegląd pozostałych kluczy: `src/http/routes.ts`, `weakeningSettings`. |
| `GET /mcp/describe` | | wynik `McpModule.describe()` (mapa MCP w panelu) |
| `GET /clients` | | `{items:[AgentClient]}` |
| `POST /clients/:id/connect` | `{transport?, withInstructions?}` | `{files,backups,warnings}`. Wpis HTTP niesie token: plik dostaje prawa tylko dla właściciela (0600 na POSIX, także kopie zapasowe), a `warnings` zawiera `{code:"client.token_in_config", file}`. Klient bez zapisu do pliku: `409 client.manual` z `data:{id, reason, file, snippet}` (fragment do wklejenia przez użytkownika). Sesja panelu nigdy nie dostaje tokenu (U-02): `transport:"http"` z sesji dla klienta „manual” daje `409 client.manual` z fragmentem, w którym zamiast tokenu stoi `<CZUJKA_TOKEN>`, plus `data.tokenPlaceholder:"<CZUJKA_TOKEN>"` i `data.command:"czujka connect <id> --http"`; dla klienta z zapisem do pliku `403 client.token_required` z `data:{id, transport:"http", command:"czujka connect <id> --http"}` i żaden plik nie jest ruszany. Wpis HTTP z prawdziwym tokenem zapisuje tylko posiadacz tokenu (CLI). `transport:"stdio"` z sesji działa jak dotąd. |
| `POST /clients/:id/disconnect` | | `{files, removedBackups}`: kasuje też nasze kopie zapasowe, które wciąż zawierają token. |
| `GET /service` · `POST /service/install` · `POST /service/uninstall` | | stan autostartu |

## Strumień zdarzeń

`GET /api/v1/stream?ticket=<bilet>` (panel, bilet z `POST /api/v1/stream/ticket`) albo `GET /api/v1/stream` z tokenem Bearer: `text/event-stream`. Każde zdarzenie magistrali (`src/core/bus.ts`) jako `event: <nazwa>` i `data: <JSON>`. Co 25 s komentarz `: ping`. Strumień żyje tak długo jak poświadczenie, które go otworzyło (T-02): przed każdym zdarzeniem i przy każdym pingu demon sprawdza, czy sesja nadal jest ważna (bez przedłużania jej) albo czy token nie został zmieniony; jeśli nie, zamyka strumień. Rotacja tokenu zamyka od razu wszystkie strumienie, wylogowanie strumienie tej sesji; wygaśnięcie sesji (12 h bez ruchu, 7 dni) zamyka strumień najpóźniej przy następnym pingu i żadne zdarzenie nie wychodzi po nim. Panel po zamknięciu strumienia pobiera nowy bilet; `401` oznacza, że trzeba się zalogować ponownie. Panel po zdarzeniu odświeża tylko to, czego ono dotyczy. Najwyżej 20 strumieni razem i 4 na sesję albo token: piąty zamyka najstarszy tej samej sesji. Pełna pula nie odmawia nowemu poświadczeniu: zamykany jest najstarszy strumień właściciela, który ma ich najwięcej (U-17); `429 stream.limit` zostaje tylko jako twardy sufit, praktycznie nieosiągalny. Zdarzenia wysyłane sesji panelu przechodzą przez filtr tokenu (U-02).

## MCP

`POST /mcp`: patrz `docs/MCP.md`. `GET` i `DELETE` zwracają `405` z `Allow: POST`.

- **Limit wywołań (S-18).** 1200 wywołań narzędzi na minutę na klucz `<principal>|<adres połączenia>` (principal: `token` albo `anonymous` przy `mcp.requireToken=false`; adres z `requestIP`, dla stdio: `stdio`), 2400 razem. Nazwa klienta (`clientInfo.name`) nie jest częścią klucza: zmiana nazwy nie daje nowej puli. Przekroczenie: wynik `isError` z `_meta["czujka/errorCode"] = "mcp.rate_limited"`. W dzienniku (rodzaj `mcp`) odrzucenia to jeden wiersz `mcp.rate_limited` na klienta na minutę, z licznikiem (U-25), nie wiersz na wywołanie.
- **Kody błędów narzędzi** w `_meta["czujka/errorCode"]` wyniku `isError`: `tool.usage`, `tool.invalid_arguments`, `mcp.rate_limited`, `guidelines.invalid`, `guidelines.weakening_refused` (agent próbował osłabić bramkę: `exposure`, `criticality`, `blockAt`, `minSeverity`, `exclude`, `disabledRules`, `relaxDevDependencies`, `ecosystems`, `gateExemptEcosystems`), `risk.needs_human` (pakiet złośliwy, P1, reguła konfiguracji), `risk.too_many` (więcej niż 5 na projekt w 24 h), `risk.reason_too_short` (powód krótszy niż 20 znaków), `risk.not_found`, `risk.until_invalid`, `project.path_forbidden` i `project.path_contains_home` (`scan_project` na korzeniu dysku, katalogu domowym albo folderze, który go zawiera).
- **Bramka w odpowiedziach MCP (N-19).** `scan_project` i `project_status` mają `blockReasons` w `outputSchema`: kody silnika (`findings`, `scan.incomplete`, `scan.failed`, `data.missing`, `source.vanished`) i kody MCP: `project.enclosing` (zablokowany projekt obejmujący folder), `project.nested` (zablokowany projekt w środku folderu), `project.nested_stale` i `project.enclosing_stale` (taki projekt mógł się zmienić od swojego skanu: pliki, które czytał, albo foldery z nimi zmienione później, skan starszy niż skan folderu nadrzędnego, nigdy nie skanowany), `project.stale` (stan projektu, o który pytano, może różnić się od plików; zawsze po restarcie demona i dla folderu niezarejestrowanego wewnątrz projektu) i `project.nested_limit` (obejmujący projekt ma już 16 projektów w środku: folder nie jest skanowany ani rejestrowany). Folder wewnątrz zarejestrowanego projektu jest zawsze skanowany jako własny projekt z ustawieniami projektu nadrzędnego, a odpowiedź to najsurowsza z bramek (U-01, N-03). Projekt założony przez agenta, którego folder zniknął, jest usuwany (zdarzenie `project.pruned`). Kopia robocza gita i klon z tym samym `origin` dziedziczą ustawienia projektu głównego (U-07). `name` w `scan_project` działa tylko przy rejestracji (U-18). T-01: `scan_project` na folderze, który zawiera zarejestrowane projekty, skanuje je ponownie w tym samym wywołaniu (najwyżej 16, każdy z własnymi ustawieniami); bramka odpowiedzi to najsurowsza z własnej i ich bram. Nowy projekt nadrzędny rejestrowany przez agenta dostaje najsurowsze ustawienia projektów w środku (`exposure`, `criticality`, `blockAt`, `relaxDevDependencies:false`, suma `ecosystems`). `project_status` nie skanuje i odpowiada PASS tylko ze stanu, który umie pokazać jako świeży (ostatni skan w tym uruchomieniu demona, pełne listy do 5000 folderów i 5000 plików, nic niezmienione); inaczej `project.stale` i pole `stale: true` (U-06). Projekt w środku, który mógł się zmienić, zamyka odpowiedź z `project.nested_stale`. W `related` każdy wpis ma też `stale`. Zasób `czujka://projects` ma to samo pole. Odmowy ścieżki w `scan_project`: `project.path_forbidden` (korzeń dysku, katalog domowy) i `project.path_contains_home` (folder nad katalogiem domowym).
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
| `admin` | `finding.fixed`, `source.vanished_confirmed`, `project.pruned` | Zamknięcie znalezisk z powodem (`version.changed`, `package.removed`, `source.vanished`, `config.resolved`, `advisory.changed`); potwierdzenie przez człowieka; usunięcie projektu agenta bez folderu. |
| `mcp` | `mcp.rate_limited` | Jeden wiersz na klienta na minutę. |

Dziennik jest przycinany kubełkami: zwykłe rodzaje do 50 000 wierszy i 90 dni na rodzaj, `admin` i `security` do 50 000 wierszy i 400 dni na kubełek autora (agent MCP albo inny) i poziomu (U-25).
