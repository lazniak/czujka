# Czujka: architektura

Stan: 2 grudnia 2026, wersja 0.1. Dokument jest wiążący dla kodu. Gdy kod i dokument się rozjadą, poprawka dokumentu idzie w tej samej zmianie co kod.

## 1. Co to jest

Czujka to jeden program działający w tle na komputerze programisty. Robi trzy rzeczy:

1. Pobiera publiczne bazy podatności w całości i trzyma je w lokalnej bazie SQLite.
2. Porównuje je lokalnie z tym, co jest w projektach i w systemie użytkownika.
3. Odpowiada agentom kodującym (MCP) i człowiekowi (panel w przeglądarce) na pytanie: czy to, czego używam, ma znaną wadę, i co z tym zrobić.

Zasada nadrzędna, wzięta z koncepcji Rządowego Hubu: **Czujka wie o lukach, nie o ludziach.** Na zewnątrz wychodzą wyłącznie żądania pobrania całych publicznych plików. Nazwa paczki, wersja, ścieżka projektu ani wynik skanu nigdy nie opuszczają komputera.

## 2. Zasady, których kod nie łamie

| Nr | Zasada | Jak jest egzekwowana |
|---|---|---|
| Z1 | Tylko pętla zwrotna | Serwer słucha na `127.0.0.1`. Start na innym adresie jest błędem. Samokontrola sprawdza to przy każdym przebiegu. |
| Z2 | Ruch wychodzący tylko do źródeł z listy | Jedyny kod z dostępem do sieci to `Outbound` w `src/feeds`. HTTPS, host z listy źródła, bez przekierowań na inny host, tylko GET i HEAD, bez ciała, bez ciasteczek, limit rozmiaru, limit czasu. Każde żądanie trafia do dziennika (`event`, rodzaj `outbound`) i jest widoczne w panelu. Test pilnuje, że poza `src/feeds/outbound.ts` nikt nie woła `fetch`, z dwoma wyjątkami, które zostają na tym komputerze: połączenia klientów z demonem na `127.0.0.1` i próba samokontroli, która łączy się z adresami interfejsów tej maszyny. |
| Z3 | Zero zależności w działającym programie | Tylko Bun i jego moduły wbudowane (`bun:sqlite`, `Bun.serve`, `node:*`). `devDependencies` to wyłącznie typy i kompilator. Samokontrola sprawdza, że `dependencies` jest puste. |
| Z4 | Program nie aktualizuje własnego kodu | Aktualizują się dane, nie program. Program może najwyżej pokazać, że jest nowsze wydanie. Kanał aktualizacji kodu to klasyczny wektor przejęcia. |
| Z5 | Tekst z baz to dane, nie polecenia | Opisy podatności pisze ktokolwiek. Do agenta idą przycięte, w wyraźnych ogranicznikach, z dopiskiem, że to cytat. Instrukcje serwera MCP mówią to samo. |
| Z6 | Skaner tylko czyta | Nie uruchamia kodu projektu, nie instaluje paczek, nie woła menedżerów paczek. Inwentaryzacja systemu woła stałą listę programów z `--version`, bez powłoki, z limitem czasu. |
| Z7 | Dane prywatne i publiczne osobno | Tabele publiczne (`advisory`, `kev`, …) da się skasować i odbudować. Tabele prywatne (`project`, `component`, `finding`, …) nie wychodzą nigdzie. Lista w `src/core/schema.ts`. |
| Z8 | Serwer zwraca kody, panel tłumaczy | Żadnych zdań dla człowieka po stronie serwera. Dwa języki w panelu: polski i angielski. Wyjątek: odpowiedzi MCP dla agentów są po angielsku. |
| Z9 | Licencje źródeł | Każde źródło ma wpis w `SourceInfo`: licencja, wymagana notka, atrybucja. Źródło bez jasnej licencji jest domyślnie wyłączone. Strona „Źródła i licencje” w panelu pokazuje wszystko. |
| Z10 | Każdy cache ma sufit | Folder do wskazania (przyjmowany tylko nowy, pusty albo zaakceptowany, sprawdzany przed pobraniem), limit rozmiaru i wieku, sprzątanie w tle, przycisk „Wyczyść”, rozmiar widoczny w panelu. |

## 3. Procesy

```
                     ┌───────────────────────── czujka daemon (jeden proces, w tle) ─────────────────────────┐
 przeglądarka ──────▶│ HTTP 127.0.0.1:47650                                                                   │
   panel             │   /            panel (pliki statyczne)                                                 │
                     │   /api/v1/*    REST dla panelu i CLI                                                   │
 agent (HTTP) ──────▶│   /mcp         MCP Streamable HTTP (JSON, bez sesji, obie epoki protokołu)             │
                     │                                                                                        │
 agent (stdio) ─▶ czujka mcp ─▶ /mcp  cienki most: stdin/stdout ⇄ HTTP                                        │
                     │                                                                                        │
                     │  silnik ── skaner ── źródła ── samokontrola ── platforma                               │
                     │     │                   │                                                              │
                     │     ▼                   ▼                                                              │
                     │  SQLite (WAL)      Outbound ──▶ tylko hosty źródeł, tylko pobranie całych plików       │
                     └────────────────────────────────────────────────────────────────────────────────────────┘
```

Demon startuje przy logowaniu. Windows: zadanie Harmonogramu „Czujka” (gdy Harmonogram odmówi, wpis HKCU Run); ikona zasobnika to osobny wpis HKCU Run, który uruchamia `czujka tray`. Linux: `systemd --user`. macOS: LaunchAgent. Start w tle (`czujka start`, autostart) na Windows idzie przez `Start-Process -WindowStyle Hidden`, więc demon nie dziedziczy uchwytów wołającego i nie pokazuje okna. Panel otwiera się pod adresem `http://127.0.0.1:47650` komendą `czujka open`, z zasobnika albo ze skrótu w menu.

## 4. Moduły i własność plików

Moduły rozmawiają tylko przez interfejsy z `src/core/contracts.ts`. Każdy moduł eksportuje jedną fabrykę z `index.ts`.

| Katalog | Fabryka | Odpowiada za |
|---|---|---|
| `src/core` | (biblioteka) | Typy, schemat bazy, ścieżki, ustawienia, magistrala zdarzeń, dziennik, kontrakty |
| `src/feeds` | `createFeeds(core)` | `Outbound`, czytnik ZIP (zip64), adaptery źródeł, harmonogram, cache pobrań, migawka i wycofanie |
| `src/scan` | `createScanner(core)` | Parsery manifestów i lockfile, schematy wersji, reguły konfiguracji, inwentaryzacja systemu |
| `src/engine` | `createEngine(core, feeds, scanner, platform)` | Projekty, dopasowanie, priorytety, znaleziska, wytyczne, wyszukiwarka, statystyki, powiadomienia |
| `src/http` | `createHttpServer(modules, mcp)` | Serwer, zabezpieczenia, REST, SSE, logowanie panelu |
| `src/mcp` | `createMcp(modules)` | Protokół MCP (obie epoki), narzędzia, prompty, zasoby, most stdio |
| `src/ui` | `createUi()` | Panel: pliki statyczne, słowniki PL/EN, ikona |
| `src/selfcheck` | `createSelfCheck(modules)` | Samokontrola i kanarki |
| `src/platform` | `createPlatform(core)` | Autostart, powiadomienia systemowe, zasobnik, podłączanie agentów |
| `src/cli` | `main.ts` | Komendy `czujka …` |
| `src/daemon.ts` | | Składa moduły w całość |

Testy: `test/<moduł>/*.test.ts`, uruchamiane przez `bun test`. Każdy moduł ma testy własne z atrapami sąsiadów.

## 5. Dane

Schemat: `src/core/schema.ts`. Typy wierszy: `src/core/types.ts`.

### 5.1 Źródła

Ostateczna lista, adresy i licencje: `docs/research/zrodla-licencje.md` i `docs/ZRODLA-I-LICENCJE.md`. Założenia projektowe:

| Źródło | Co daje | Tryb |
|---|---|---|
| OSV.dev, zrzut per ekosystem | Podatności paczek (GHSA, PYSEC, RUSTSEC, GO, …) i złośliwe paczki (MAL) | Domyślnie 19 ekosystemów: 14 językowych (npm, PyPI, crates.io, Go, Maven, NuGet, Packagist, RubyGems, Hex, Pub, GitHub Actions, SwiftURL, Hackage, CRAN), Bitnami oraz Alpine, Rocky Linux, AlmaLinux i Red Hat. Debian (licencja niejawna) i Ubuntu (CC-BY-SA, ok. 940 MB) włącza tylko człowiek, po pokazaniu notki. Chainguard, Wolfi (CC-BY-NC-ND), SUSE i inne bez jawnej licencji: nie pobieramy wcale, także nie zrzutu zbiorczego. |
| CISA KEV | Luki wykorzystywane w atakach | Domyślnie |
| FIRST EPSS | Prawdopodobieństwo wykorzystania luki | Domyślnie |
| endoflife.date | Koniec wsparcia środowisk, systemów, baz, serwerów | Domyślnie |
| MITRE CWE | Nazwy klas błędów | Domyślnie |
| ENISA EUVD | Mapowanie identyfikatorów EUVD na CVE | Wyłączone, włącza tylko człowiek |
| NVD, lista CVE | CPE, pełne CVE | Opcjonalnie, bez kanału pobierania w wersji 0.1 |

Domyślnie włączonych jest 23 źródła: 19 ekosystemów OSV, KEV, EPSS, endoflife.date i CWE. Skan niczego nie włącza i niczego nie dociąga: zestaw pobieranych danych nie zależy od tego, co leży w projektach (`ensureEcosystems()` niczego nie włącza). Powód: gdyby źródło włączało się dopiero po wykryciu ekosystemu, sam ruch sieciowy zdradzałby, w czym użytkownik pisze. Źródło wyłączone przez człowieka zostaje wyłączone, a projekt, który go potrzebuje, ma bramkę zamkniętą (§5.6).

Nazwy paczek zapisuje się i wyszukuje wyłącznie przez `normalizeName()` z `src/core/ecosystems.ts`.

### 5.2 Aktualizacja danych

1. Harmonogram budzi się co minutę i bierze źródła, którym minął termin (`next_due_at`). Jedno naraz.
2. Żądanie warunkowe (`If-None-Match`, `If-Modified-Since`). Odpowiedź 304 kończy sprawę.
3. Pobranie do pliku tymczasowego w cache, zapis atomowy, SHA-256. Folder cache poza katalogiem danych jest przed pobraniem sprawdzany ponownie (właściciel, cudze prawo zapisu, dowiązania; wynik ważny 10 minut). Niepowodzenie to błąd źródła `feed.cache_insecure` i zdarzenie `daemon.cache_insecure`. Skrót pliku z cache jest przed importem i przy odpowiedzi 304 porównywany z zapisanym przy pobraniu: niezgodność to `feed.cache_tampered`, plik jest usuwany, a stare dane zostają.
4. Walidacja kształtu każdego rekordu. Rekord wadliwy jest pomijany i liczony.
5. **Bezpiecznik masowego zniknięcia** liczy zbiór aktywnych identyfikatorów wpisów, nie wpisy archiwum, także przy aktualizacjach przyrostowych. Odrzuca aktualizację, gdy znika ponad 30% identyfikatorów (co najmniej 10; `feed.mass_drop`) albo ponad 5% zostaje wycofanych lub opróżnionych (co najmniej 20; `feed.mass_withdrawn`). Porównuje też ze szczytem z 30 dni i ze stratą skumulowaną (`feed.mass_drop_30d`), więc utrata rozłożona na etapy też jest zatrzymana. Zostają stare dane, panel pokazuje błąd, a powiadomienie systemowe ma poziom alarmu. Przyjęcie spadku to decyzja człowieka o jednym źródle (`czujka update <źródło> --accept-shrink --yes` albo `acceptShrink` w REST), zostawia zdarzenie `feed.shrink_accepted` i zaczyna okno od nowa. Granica: strata do 30% w 30 dni przechodzi.
6. Zapis w jednej transakcji per źródło. Przerwanie niczego nie psuje.
7. Zdarzenie `feed.finished` z listą zmienionych identyfikatorów. Silnik dopasowuje projekty ponownie i podnosi powiadomienia. Wpis, który zniknął albo został wycofany, zamyka znaleziska z powodem `advisory.changed` (zdarzenie `feed.records_gone` wymienia próbkę). Osobny stan „wycofane przez źródło” jest odłożony.

Lista wersji (`affected.versions`) jest zapisywana tylko wtedy, gdy wpis nie ma zakresów typu `SEMVER` ani `ECOSYSTEM`, albo gdy lista ma najwyżej 500 pozycji. Opis (`details`) jest cięty do 20 000 znaków.

Awaria źródła: ponowienie z rosnącą przerwą (5 min, 30 min, 2 h, potem zwykły rytm). Źródło bez sukcesu dłużej niż trzy swoje okresy dostaje status `stale` i panel to pokazuje. Źródło w błędzie albo nieaktualne, którego ostatni sukces jest starszy niż 7 dni, przestaje być zaufane: projekt z jego ekosystemem dostaje ostrzeżenie `feed.stale_error`, a bramka zamyka się powodem `data.missing` (§5.6). Odpowiedź „czysto” dla agenta zawsze niesie wiek danych.

### 5.3 Dopasowanie

Dla każdego składnika projektu: wpisy `affected` o tym samym `(ecosystem, name)`, potem `ScannerModule.isAffected()` (semantyka OSV: wersja na liście `versions` albo w dowolnym zakresie). Wersja nieznana albo nieparsowalna daje znalezisko z pewnością `needs_review`, nie ciszę. Wpisy wycofane (`withdrawn`) są pomijane.

Identyfikatory CVE wpisu (własny albo z aliasów) łączą go z KEV i EPSS.

### 5.4 Priorytet i termin

Klasy i terminy wzorowane na progach ryzyka z dyrektywy CISA BOD 26-04: 3 dni, 14 dni, 60 dni, przy najbliższej aktualizacji.

| Klasa | Termin | Warunek (pierwszy pasujący) |
|---|---|---|
| P1 | 3 dni | Złośliwa paczka. Albo luka z KEV. Albo EPSS ≥ 0,5. Albo krytyczna w projekcie wystawionym do internetu. |
| P2 | 14 dni | Krytyczna. Albo wysoka z EPSS ≥ 0,1. Albo wysoka w projekcie wystawionym do internetu. Albo środowisko po końcu wsparcia w projekcie wystawionym do internetu. Albo reguła konfiguracji o wadze krytycznej. |
| P3 | 60 dni | Wysoka. Albo średnia. Albo środowisko po końcu wsparcia. Albo reguła konfiguracji o wadze wysokiej. |
| P4 | Przy aktualizacji | Niska, nieznana, pozostałe reguły konfiguracji. |

Korekty po wyznaczeniu klasy:

- Zależność tylko deweloperska: o jedną klasę niżej (domyślnie; wyłącza `relaxDevDependencies: false`). Nie dotyczy złośliwych paczek.
- Projekt o krytyczności `high`: o jedną klasę wyżej, nie wyżej niż P1.
- Projekt o ekspozycji `local`: P2 i niżej o jedną klasę niżej. P1 zostaje.
- Pewność `needs_review`: nie wyżej niż P2. Nie dotyczy złośliwych paczek.

Dwie dolne granice, których żadna korekta nie przebija:

- **Paczka złośliwa jest zawsze P1.** Złośliwa to paczka z wpisu `MAL-*` albo z wpisu o klasie błędu CWE-506. Także wtedy, gdy projekt nie podaje dokładnej wersji (np. `evilpkg>=1.0` albo manifest bez lockfile), paczka jest zależnością deweloperską, projekt ma ekspozycję `local` albo krytyczność `low`. Wpis złośliwy obejmujący wszystkie wersje dotyczy każdej wersji, którą ktoś zainstaluje.
- Luka z KEV z potwierdzonym dopasowaniem nie spada poniżej P2.

Każde znalezisko niesie listę powodów (`reasons`), żeby człowiek i agent widzieli, skąd klasa. Funkcja jest czysta i ma tabelę testów.

Światło projektu: czerwone przy otwartym P1, żółte przy P2 albo P3, zielone w pozostałych przypadkach, szare przed pierwszym skanem. Skan nieudany, skan niepełny i brak danych dla ekosystemu projektu nie dają zielonego: światło jest wtedy najwyżej żółte.

### 5.5 Wytyczne i zaakceptowane ryzyko

Projekt niesie `Guidelines` (typ w `types.ts`). Człowiek (panel, CLI) ustawia je bez ograniczeń. Agent przez MCP może je tylko zaostrzać i adnotować. Zaakceptowanie ryzyka wymaga powodu i daty końca, najdalej 180 dni. Po dacie znalezisko wraca jako otwarte. Bezterminowych wyjątków nie ma. Każda zmiana wytycznych trafia do dziennika z autorem (`panel`, `cli`, `mcp:<klient>`).

Agent nie może zamknąć znaleziska bez śladu. Status `fixed` nadaje skan, który przestał widzieć problem, albo ponowne dopasowanie po aktualizacji źródła (powód `advisory.changed`). Gdy plik z paczkami, które miały otwarte znaleziska, zniknął, skan niczego nie zamyka i bramka się zamyka (`source.vanished`) do decyzji człowieka. Każde zamknięcie ma zdarzenie `finding.fixed` z powodem: `version.changed`, `package.removed`, `source.vanished`, `config.resolved` albo `advisory.changed`.

**Agent może tylko zaostrzać.** `set_guidelines` i `scan_project` odmawiają zmiany, która osłabia bramkę, kodem `guidelines.weakening_refused`, i nic nie zapisują. Osłabienie to:

- `blockAt` obejmujący mniej klas niż obecny (np. z `P2` na `P1`) albo `never`,
- wyższa `minSeverity`,
- nowe wzorce w `exclude`,
- nowe pozycje w `disabledRules`,
- `relaxDevDependencies` z `false` na `true`,
- usunięcie ekosystemu z `ecosystems`,
- nowa pozycja w `gateExemptEcosystems` (pole opisane w §5.6),
- niższa `exposure` (kolejność: `internet`, `internal`, `local`) albo `criticality` (`high`, `normal`, `low`).

Nowy projekt agent rejestruje z wartościami domyślnymi (`exposure: internal`, `criticality: normal`) albo ostrzejszymi. Niższa wartość jest podnoszona do domyślnej, a odpowiedź niesie notę. Folder wewnątrz zarejestrowanego projektu jest zawsze skanowany jako własny projekt z ustawieniami projektu nadrzędnego (milszych nie przyjmie), a odpowiedź to najsurowsza z bramek własnej i obejmującej. W jednym projekcie jest najwyżej 16 takich projektów (`project.nested_limit`). Kopia robocza gita (`git worktree`) i klon z tym samym `origin` dziedziczą ustawienia projektu głównego (`src/mcp/gitlink.ts`, nic nie jest uruchamiane). `name` agent podaje tylko przy rejestracji.

**Akceptacja ryzyka przez agenta** ma granice sprawdzane w kodzie MCP i w silniku. Dla paczki złośliwej, P1, reguły, limitu i powodu każda strona wystarcza sama. Agent nie zaakceptuje:

- paczki złośliwej, także gdy poda identyfikator aliasu,
- znaleziska o priorytecie P1,
- całej reguły konfiguracji,

i dostaje wtedy `risk.needs_human`. Do tego dochodzą trzy warunki:

- najwyżej 5 akceptacji na projekt na 24 godziny, niezależnie od nazwy klienta (`risk.too_many`),
- powód to zdanie, co najmniej 20 znaków po obcięciu spacji, nie jeden znak ani jedno słowo powtórzone (`risk.reason_too_short`),
- identyfikator musi odpowiadać znalezisku tego projektu, które Czujka dziś zgłasza (`risk.not_found`).

Każda akceptacja przez agenta daje powiadomienie `risk.accepted_by_agent` i wpis w dzienniku (`ignore.added`, z kanałem). Człowiek w panelu może zaakceptować także P1 i paczkę złośliwą. Maksimum 180 dni obowiązuje obu.

### 5.6 Bramka przed commitem

Bramka zamyka się, gdy zachodzi którykolwiek z pięciu powodów. Odpowiedź (`blockReasons`) nazywa każdy z nich.

| Powód | Kiedy |
|---|---|
| `findings` | Otwarte znalezisko w klasie `blockAt` albo wyższej. Domyślnie `P1`. |
| `scan.failed` | Ostatni skan zakończył się błędem. Wcześniejsze znaleziska zostają. |
| `scan.incomplete` | Skan nie przeczytał wszystkiego: plik za duży, błąd parsera, plik nie do otwarcia, dowiązanie, część pliku niezrozumiana, znany format bez czytnika, katalog zbyt duży na sprawdzenie nazw, limit plików albo głębokości, przekroczony czas (120 s), wadliwa linia `.gitignore`. |
| `data.missing` | Dla ekosystemu składnika nie ma danych: źródło nigdy nie zostało pobrane, jest w błędzie od ponad 7 dni, zostało wyłączone przez człowieka albo żadna publiczna baza nie obejmuje ekosystemu (np. CocoaPods, JSR). |
| `source.vanished` | Plik, w którym były paczki z otwartymi znaleziskami, nie jest już czytany (przeniesiony, przemianowany, schowany albo usunięty). Znaleziska zostają otwarte. Potwierdzić, że plik zniknął na stałe, może tylko człowiek (`czujka scan --confirm-vanished`, `confirmVanished` w REST). |

Zasady:

- **Cisza nie znaczy „czysto”.** Plik, którego Czujka nie umie przeczytać, i ekosystem bez danych zamykają bramkę. Akceptacja znalezisk jej nie otworzy: trzeba naprawić repozytorium (albo poczekać na dane), albo człowiek decyduje w panelu.
- **`blockAt: never` wyłącza tylko powód `findings`.** `scan.failed`, `scan.incomplete`, `data.missing` i `source.vanished` zamykają bramkę zawsze.
- **Stan jest liczony na bieżąco.** Powód `data.missing` wynika z aktualnej listy źródeł, więc źródło pobrane (albo wyłączone) po skanie zmienia bramkę od razu.
- **MCP dokłada powody własne.** `project.enclosing` i `project.nested` (zarejestrowany projekt obejmujący folder albo wewnątrz niego ma zamkniętą bramkę), `project.enclosing_stale` i `project.nested_stale` (taki projekt mógł się zmienić od swojego skanu), `project.stale` (stan projektu, o który pytano, mógł się zmienić) i `project.nested_limit` (16 projektów w środku). Skan jednego folderu nie zastępuje bramki innego zarejestrowanego folderu.
- **Świeżość stanu projektu.** `project_status` w MCP i zasób `czujka://projects` odpowiadają PASS tylko ze stanu, który silnik umie pokazać jako świeży (`isStale`): ostatni skan był w tym uruchomieniu demona, skaner oddał pełne listy odwiedzonych folderów i przeczytanych plików (do 5000 każda), a żaden z nich nie zmienił się, nie zniknął i nie stał się dowiązaniem. Inaczej BLOCKED `project.stale` i polecenie `scan_project`. To heurystyka na czasach plików; `scan_project` skanuje od nowa i na niej nie polega. `GET /api/v1/projects/:id` ma pole `stale`.
- **Wyłączenie ekosystemu z bramki (`gateExemptEcosystems`) ustawia tylko człowiek**, w panelu. Dotyczy wyłącznie ekosystemu, dla którego żadna publiczna baza nie istnieje (`ecosystem.unknown`), albo źródła, które człowiek sam wyłączył. Źródło, które nigdy się nie pobrało albo od dni zawodzi, nigdy nie jest wyłączone z bramki: to usterka, nie decyzja. Skan zostawia wtedy notę `gate.exempt` (informacja, nie blokada), a panel pokazuje wyłączenie pod bramką. Agent może takie wyłączenie wyłącznie usunąć.
- **Panel pod zamkniętą bramką** pokazuje tabelę ostrzeżeń z kolumnami Plik, Kod, Co się stało i Co możesz zrobić. Ta ostatnia ma trzy działania, wszystkie dla człowieka: „Otwórz Źródła” (brak albo błąd źródła), „Nie blokuj z tego powodu” (wyłączenie ekosystemu z bramki, po potwierdzeniu) i „Pomiń ten plik” (dopisanie pliku do pomijanych ścieżek, po potwierdzeniu).

## 6. Skaner

Wejście: folder. Wyjście: `ScanResult` (składniki, trafienia reguł, ostrzeżenia). Lockfile ma pierwszeństwo przed manifestem. Sam manifest daje składniki bez dokładnej wersji (`spec`), a więc wyniki „do weryfikacji”.

**Nazwy plików.** Nazwy lockfile i manifestów są porównywane bez względu na wielkość liter, na każdym systemie. `Package-Lock.json` jest czytany jak `package-lock.json`: menedżery paczek otwierają taki plik na NTFS i APFS, a repozytorium sklonowane na Linuksie bywa używane na Windows.

**Katalogi pomijane.** Skaner w ogóle nie wchodzi do `node_modules`, `.git`, `.hg`, `.svn`, `bower_components` i `site-packages`. Zależności instalowane opisuje lockfile nad nimi. Pozostałe katalogi z listy pomijanych (`vendor`, `deps`, `.venv`, `venv`, `build`, `dist`, `target`, `obj`, `_build`, `.next`, `.gradle`, `.terraform`, `coverage` i inne) są sondowane po nazwach plików, bez czytania treści, do 3 poziomów w głąb i do 2000 wpisów. Żaden plik obok ani w środku (`pyvenv.cfg`, `go.mod`, pusty manifest) nie wyłącza sondy. Lockfile znaleziony w takim katalogu jest czytany, a pliki konfiguracji (`Dockerfile` i podobne) przechodzą przez reguły. Osobne repozytorium (folder z wpisem `.git`) w pomijanym katalogu jest tylko wymienione informacyjnym `scan.nested_repo`. Folder paczki w `vendor/` albo `deps/` o nazwie z `composer.lock` lub `mix.lock` nie jest czytany. Dowiązanie albo punkt połączenia do folderu daje informacyjne `scan.reparse_point`.

**Wzorce workspaces.** Wzorce `workspaces`, `members` (Cargo, uv), `modules` (Maven) i `pnpm-workspace.yaml` są rozwijane na prawdziwych folderach przez `src/scan/glob.ts` (budżet kroków, `**` do 5000 folderów, najwyżej 16 gwiazdek). Wzorzec z klamrami, za długim segmentem albo po wyczerpaniu limitu daje `scan.skipped_dir_not_probed` (skan niepełny). Członek spoza korzenia to `manifest.partial` z `outside:N`. Parser YAML ma budżet węzłów (250 000 plus długość tekstu) i przyjmuje tylko skalar jako klucz mapy: przekroczenie to `manifest.parse_failed` (`yaml:too_many_nodes`). Obok pliku projektu narzędzia sondowanie jest płytsze (2 poziomy dla `vendor` obok `go.mod`, `composer.json` albo `Gemfile`, dla `target` obok `Cargo.toml` albo `pom.xml`, dla `build` obok plików Gradle albo CMake, dla `obj`, `_build` i `.terraform`; 1 poziom dla `deps` obok `mix.exs`), żeby kopie manifestów należących do samego narzędzia nie były czytane jak projekty. Katalog większy niż 2000 wpisów daje ostrzeżenie `scan.skipped_dir_not_probed` i skan niepełny. Wzorce `exclude` z wytycznych działają dodatkowo.

Czytane formaty (wersja 0.1):

| Ekosystem | Pliki |
|---|---|
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` (v1 i berry), `bun.lock`, `deno.lock`, `package.json` |
| PyPI | `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pdm.lock`, `pyproject.toml`, `Pipfile` |
| crates.io | `Cargo.lock`, `Cargo.toml` |
| Go | `go.mod`, `go.sum` |
| Maven | `pom.xml`, `gradle.lockfile`, `build.gradle(.kts)` (proste deklaracje), `gradle/libs.versions.toml` |
| NuGet | `packages.lock.json`, `*.csproj` (także `.fsproj` i `.vbproj`), `packages.config`, `Directory.Packages.props` |
| Packagist | `composer.lock`, `composer.json` |
| RubyGems | `Gemfile.lock`, `gems.locked` |
| Hex, Pub | `mix.lock`, `pubspec.lock` |
| SwiftURL | `Package.resolved` (wersje 1 do 3) |
| CocoaPods | `Podfile.lock` |
| GitHub Actions | `.github/workflows/*.yml` |
| Obrazy i środowiska | `Dockerfile*`, `docker-compose*.yml`, `.nvmrc`, `.node-version`, `.python-version`, `.tool-versions`, `runtime.txt`, `global.json` |

`deno.lock` daje składniki npm (sprawdzane w danych npm) oraz składniki ekosystemu JSR. Dla JSR i dla CocoaPods nie ma publicznej bazy w Czujce, więc ich składniki kończą jako `ecosystem.unknown`: są policzone, ale nie sprawdzone, a bramka zostaje zamknięta powodem `data.missing`, dopóki człowiek nie wyłączy ekosystemu z bramki (§5.6).

**Znane formaty, których skaner nie czyta.** Plik wygląda jak lista zależności, ale nie ma na niego czytnika. Skaner nie milczy: zgłasza `lockfile.unsupported` albo `manifest.unsupported` z nazwą pliku, skan jest niepełny, a bramka zamknięta (§5.6). Lista (tablica `DEPENDENCY_FILE_TABLE` w `src/scan/known.ts`):

| Plik | Kiedy jest ostrzeżenie |
|---|---|
| `bun.lockb` | Gdy obok nie leży czytelny `bun.lock` co najmniej tak nowy jak on. |
| `setup.py` | Zawsze, wyjątek: czysta zaślepka `setup()` obok `pyproject.toml` albo `setup.cfg`. Pokrycie: plik blokad Pythona z własnym manifestem obok i każdą dosłowną nazwą z `install_requires` albo `pyproject.toml` ze stałą, niepustą listą `[project] dependencies`. Plik requirements nie pokrywa. |
| `setup.cfg` | Gdy deklaruje zależności (`install_requires`, `setup_requires`, `tests_require`, `[options.extras_require]`), z tym samym pokryciem co `setup.py`. |
| `Gemfile`, `gems.rb` | Gdy obok nie ma `Gemfile.lock` ani `gems.locked`. |
| `mix.exs` | Gdy obok nie ma `mix.lock`. |
| `pubspec.yaml` | Gdy obok nie ma `pubspec.lock`. |
| `Package.swift` | Gdy obok nie ma `Package.resolved`. |
| `Podfile` | Gdy obok nie ma `Podfile.lock`. |
| `conanfile.txt`, `conanfile.py`, `conan.lock`, `vcpkg.json` | Zawsze. |

Plik spoza tej tabeli i spoza czytanych formatów jest dla Czujki zwykłym plikiem. Nowa nazwa trafia do skanera jako wiersz tablicy w `known.ts`, a test sprawdza, że każdy wiersz daje składniki albo ostrzeżenie zamykające bramkę.

Reguły konfiguracji („crosskonfiguracja”) to dane plus mała funkcja. Każda ma identyfikator, wagę, obszar i linki do źródła zalecenia (CIS, OWASP, dokumentacja producenta). Trafienie niesie plik, linię i parametry, nigdy treść pliku poza jedną zredagowaną linią. Wykrycie sekretu zwraca nazwę zmiennej i typ, nigdy wartość.

Schematy wersji: semver (npm, cargo, hex, pub), PEP 440, Maven, RubyGems, Composer, NuGet, Go, dpkg, apk, rpm. Każdy z wektorami testów.

Inwentaryzacja systemu: wersja systemu, środowiska uruchomieniowe z `PATH` (node, bun, deno, python, java, dotnet, go, rustc, php, ruby, docker, git, openssl, nginx, postgres, mysql, redis, …), na Windows lista zainstalowanych programów z rejestru, na Linuksie `dpkg-query` albo `rpm`, gdy są. Wynik idzie do projektu typu `system` i jest porównywany z końcem wsparcia i z KEV. Dopasowanie po nazwie producenta i produktu jest heurystyką, więc zawsze „do weryfikacji”.

## 7. Bezpieczeństwo samej Czujki

Pełny model zagrożeń: `docs/BEZPIECZENSTWO.md`. Skrót mechanizmów:

- **Sieć przychodząca.** Tylko `127.0.0.1`. Nagłówek `Host` musi być na liście (`127.0.0.1`, `localhost`, `czujka.localhost` z portem), inaczej 421: ochrona przed DNS rebinding. Nagłówek `Origin`, gdy jest, musi być własny, inaczej 403. Brak CORS. Żądania zmieniające stan wymagają `Content-Type: application/json` i nagłówka `X-Czujka: 1`.
- **Kto pyta.** Plik z tokenem (256 bitów) w katalogu `run`, prawa tylko dla użytkownika. CLI i most stdio czytają token z pliku. MCP po HTTP wymaga `Authorization: Bearer` (ustawienie `mcp.requireToken`, domyślnie włączone). Powód: na maszynie z wieloma użytkownikami port pętli zwrotnej jest wspólny, a demon czyta pliki swojego właściciela.
  - **Panel nie używa ciasteczek.** Jednorazowy kod z `czujka open` albo z zasobnika (128 bitów, 60 sekund, jedno użycie) wchodzi w `GET /login?code=`, a serwer odpowiada przekierowaniem na `/#k=<sekret sesji>`. Sekret stoi we fragmencie adresu, więc nie trafia do serwera, logów ani nagłówka `Referer`. Panel zapisuje go w `sessionStorage` karty (znika z kartą), od razu czyści adres i wysyła w nagłówku `X-Czujka-Session`. Ciasteczka są wspólne dla wszystkich portów `127.0.0.1`, więc inny lokalny serwer mógłby je zebrać, a pamięć strony rozróżnia port. Serwer trzyma tylko SHA-256 sekretu. Sesja wygasa po 12 godzinach bez ruchu i najpóźniej po 7 dniach, jest ich najwyżej 20. Sekret z linku zastępuje działającą sesję dopiero po potwierdzeniu przez serwer (`GET /api/v1/session` daje 200 tylko dla ważnej sesji). Ciasteczko `czujka_session` z wcześniejszej kompilacji nie uwierzytelnia niczego, a przeglądarka, która je jeszcze wysyła, dostaje polecenie jego usunięcia.
  - **Rotacja tokenu.** `czujka token rotate` wymienia token. Stary przestaje działać od razu, a razem z nim kończą się wszystkie sesje panelu, bilety strumienia zdarzeń i otwarte strumienie panelu. Panel otwiera się od nowa komendą `czujka open`.
  - **Wyłączenie wymogu tokenu.** `mcp.requireToken` da się wyłączyć tylko z tokenem w ręku: `czujka settings set mcp.requireToken false`. Sesja panelu dostaje `403 settings.token_required`, a panel pokazuje tę komendę. Komendy `czujka settings get [klucz]` i `czujka settings set <klucz> <wartość>` działają przez REST z tokenem.
  - **Klient sprawdza demona, zanim wyśle token.** CLI, most stdio, `czujka open` i zasobnik wołają `GET /api/v1/ping?nonce=<losowa liczba>` i porównują `proof` = HMAC-SHA256(klucz: token, wiadomość: `czujka-ping|<nonce>|<port>`). Program, który zajął port i nie zna tokenu, nie dostaje niczego: klient kończy kodem 3 z komunikatem `daemon.impostor`. Próba nie ma limitu częstości (limit pozwalałby obcemu procesowi odciąć klientów zalewem pingów). Odpowiedź 429, 503, 408 albo przekroczenie czasu to demon zajęty, nie podszywacz: klient ponawia 3 razy co 200 ms, potem kończy z `daemon.busy` i nie wysyła tokenu.
  - **Logowanie do panelu bez śladu w liście procesów.** `czujka open` zapisuje plik `run/open-*.html` (tylko dla właściciela) z przekierowaniem na adres z kodem, otwiera go w przeglądarce, po 5 sekundach usuwa. Demon usuwa pliki starsze niż 10 sekund przy starcie i co 10 sekund. `czujka open --print` wypisuje adres z kodem na ekran, na wyraźne życzenie.
- **Panel.** `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`. Zero skryptów inline, zero zasobów z sieci. Tekst z baz wstawiany przez `textContent`, linki tylko `https:` z `rel="noopener noreferrer"`.
- **Katalog danych.** Przy każdym starcie demon utwardza folder danych. Linux i macOS: katalogi 0700, pliki 0600, właścicielem musi być ten sam użytkownik. Windows: lista dostępu bez dziedziczenia (pełna kontrola dla użytkownika, SYSTEM i Administratorów, inne konta z prawem zapisu są usuwane). Sprawdzany jest też **właściciel** katalogów i plików kluczowych (token, baza, `service.json`, `install.json`): musi nim być użytkownik, Administratorzy albo SYSTEM. Plik tokenu, którego właścicielem jest inne konto, jest usuwany i powstaje nowy (zdarzenie `auth.token_foreign_owner`). Inny obcy właściciel zatrzymuje start. Katalog cache wskazany poza katalogiem danych jest przyjmowany tylko, gdy jest nowy, pusty albo wcześniej zaakceptowany (`data/cache-dirs.json`), a jego zawartość jest sprawdzana przed zmianą praw. Folder, który nie przechodzi, nie jest używany (`daemon.cache_rejected`), a przed każdym pobraniem źródła jest sprawdzany ponownie (`feed.cache_insecure`, `daemon.cache_insecure`). Demon odmawia startu, gdy folder danych zostaje zapisywalny dla innych (`daemon.home_insecure`).
- **Ścieżki.** Projekt to istniejący folder po `realpath`. Skaner nie wychodzi poza korzeń i nie podąża za dowiązaniami na zewnątrz. Odmowa dla korzenia dysku i katalogu domowego jako całości. Ścieżki sieciowe (UNC), przestrzenie urządzeń, strumienie alternatywne, dyski mapowane na udział i dowiązania prowadzące do udziału są odrzucane (`path.not_local`) zanim system plików ich dotknie. Powód: Windows przy takiej ścieżce sam loguje się do obcego serwera i oddaje mu skrót hasła.
- **Dziennik.** Tabela `event` jest przycinana kubełkami, żeby zalew w jednym rodzaju nie wypchnął innego: zwykłe rodzaje do 50 000 wierszy i 90 dni na rodzaj, `admin` i `security` do 50 000 wierszy i 400 dni na kubełek autora (agent MCP albo inny) i poziomu. Odrzucenia przez limit częstości MCP to jeden wiersz `mcp.rate_limited` na klienta na minutę. Czas zdarzenia akceptacji ryzyka pochodzi z `core.now()`, tego samego zegara, którym liczy się limit 5 na dobę.
- **Odpowiedzi dla agentów.** Limit rozmiaru (60 000 znaków na odpowiedź), stronicowanie, opisy przycięte i oznaczone jako cytat. Ścieżki i nazwy z repozytorium (nazwa projektu, plik, paczka) przechodzą kontrolę kształtu: zwykła nazwa idzie w zdaniu jak jest, każda inna w ogranicznikach `<untrusted_…>` albo zostaje usunięta. Wewnątrz ograniczników znaki udające nawias ostry (także pełnej szerokości, matematyczne i ozdobne) są zamieniane na `‹` i `›`, więc tekst nie zamknie ramki żadną pisownią.
- **Samokontrola** (17 testów; pierwszy przebieg 2 minuty po starcie demona, potem co `selfcheck.everyHours` godzin, domyślnie 24, najwyżej 168; przycisk w panelu i `czujka doctor`):
  - `net.loopback_only`: gniazdo słucha tylko na pętli zwrotnej.
  - `http.guards`: żądanie z obcym `Host` i z obcym `Origin` dostaje odmowę (demon odpytuje sam siebie).
  - `token.strength`: token ma co najmniej 32 znaki i co najmniej 12 różnych znaków.
  - `paths.drive_type`: Windows: czy da się odczytać typ dysku (`GetDriveTypeW` przez `bun:ffi`). Gdy nie, ostrzeżenie `drive_type_unavailable`, bo dysk zmapowany na udział nie byłby rozpoznany. Na Linuksie i macOS pominięty.
  - `perms.data_dir`: Linux i macOS: katalog danych, `run` i plik tokenu bez praw dla grupy i innych. Windows: `run` i plik tokenu nie mają wpisu dla szerokich grup (Wszyscy, Użytkownicy, Uwierzytelnieni, Anonimowi, Goście), a katalog danych nie jest dla nich zapisywalny. Wpisu dla jednego, konkretnego obcego konta ten test nie wykrywa: usuwa go utwardzanie przy starcie.
  - `binary.hash`: SHA-256 pliku wykonywalnego zgodny z zapisanym przy instalacji.
  - `deps.own`: brak zależności w programie, a `bun.lock` narzędzi deweloperskich przechodzi własny skan.
  - `schema.version`: wersja schematu bazy (obecnie 3) zgodna z wersją oczekiwaną przez program.
  - `db.integrity`: `PRAGMA integrity_check` i `foreign_key_check`.
  - `feeds.fresh`: każde włączone źródło ma dane młodsze niż trzy okresy.
  - `outbound.allowlist`: w dzienniku nie ma żądania do hosta spoza listy.
  - `clock`: zegar systemowy nie odbiega rażąco od dat w źródłach.
  - `canary.*` (pięć testów): znane pary muszą zostać wykryte na żywych danych: `log4j-core 2.14.1` (CVE-2021-44228, w KEV), `lodash 4.17.20` (wersja naprawiona tego samego wpisu musi wyjść czysta), `event-stream 3.3.6` (złośliwa), `requests 2.5.0` oraz jeden aktualny wpis złośliwy wybrany z bazy (`canary.malicious`). Kanarek, który milczy, to czerwony alarm: baza albo dopasowanie nie działa. Gdy dane potrzebnego ekosystemu nie są jeszcze pobrane, kanarek jest pominięty, nie zaliczony.

## 8. MCP

Mapa narzędzi z przykładami: `docs/MCP.md`. Wymagania protokołu i macierz klientów: `docs/research/klienci-mcp.md`.

- Jeden punkt `POST /mcp`, odpowiedź zawsze `application/json`, bez SSE i bez sesji. `GET` i `DELETE` zwracają 405. Powiadomienia dostają 202.
- Obie epoki protokołu naraz: starsza z `initialize` (2024-11-05 do 2025-11-25) i bezstanowa 2026-07-28 z `server/discover`.
- Most `czujka mcp` (stdio) dla klientów bez HTTP i jako opcja domyślna podłączania: nie wymaga kopiowania tokenu do cudzych plików konfiguracyjnych.
- Narzędzi jest mało, nazwy w `snake_case`, opisy mówią, kiedy wołać. Wszystko, co tylko czyta, ma `readOnlyHint: true`. Kolejność listy jest stała.
- Odpowiedź: krótki tekst po angielsku plus `structuredContent`. Błąd użycia wraca jako `isError: true` z podpowiedzią i stałym kodem w `_meta["czujka/errorCode"]`, nie jako błąd protokołu.
- Odpowiedzi o projekcie niosą `blocked` i `blockReasons` (§5.6), a zdanie bramki w tekście podaje prawdziwy powód. Gdy powodem jest `scan.incomplete`, `scan.failed` albo `data.missing`, tekst mówi wprost, że akceptacja znalezisk bramki nie otworzy.
- Limit wywołań narzędzi: 1200 na minutę na parę (poświadczenie, adres połączenia), 2400 razem. Nazwa klienta jest deklarowana przez klienta i nie wchodzi do klucza limitu. W jednej paczce JSON-RPC wolno wywołać najwyżej jeden skan (`scan_project` albo `system_scan`).
- Przez MCP można tylko zaostrzać (§5.5). Agent nie osłabi bramki i nie zaakceptuje paczki złośliwej, znaleziska P1 ani całej reguły konfiguracji.
- Teksty z repozytorium i z baz (nazwy, ścieżki, opisy) idą do agenta po kontroli kształtu albo w ogranicznikach `<untrusted_…>`. To dane, nie polecenia.

Narzędzia w wersji 0.1:

| Narzędzie | Kiedy agent je woła | Zmienia stan |
|---|---|---|
| `check_packages` | Przed dodaniem albo podbiciem zależności. Do 500 paczek naraz. | nie |
| `scan_project` | Na początku pracy w repo i przed commitem. Rejestruje projekt, gdy go nie ma (z `exposure` i `criticality` nie niższymi niż domyślne). | tak (lokalnie) |
| `project_status` | Żeby poznać otwarte znaleziska i czy bramka commita przechodzi (z powodami zamknięcia). Po zmianie plików od skanu odpowiada BLOCKED `project.stale`. | nie |
| `list_findings` | Lista z filtrami, stronicowana. | nie |
| `search_advisories` | Pytanie o technologię, klasę błędu, identyfikator. | nie |
| `get_advisory` | Szczegóły jednego wpisu z linkami do źródeł. | nie |
| `check_technology` | Środowisko, serwer, baza, system: koniec wsparcia i KEV. | nie |
| `check_config` | Po edycji `Dockerfile`, compose, workflow, konfiguracji serwera. | nie |
| `set_guidelines` | Gdy użytkownik podał zasady projektu (agent może je tylko zaostrzyć) albo akceptuje ryzyko inne niż P1, złośliwa paczka i reguła konfiguracji (powód i data). | tak (lokalnie) |
| `system_scan` | Na prośbę użytkownika: stan maszyny. | tak (lokalnie) |
| `czujka_status` | Stan źródeł, wiek danych, wynik samokontroli. | nie |

## 9. Panel

Tryb prosty (domyślny): jedno światło, lista projektów ze światłami, najpilniejsze znaleziska z jednym zdaniem „co zrobić” i linkami wprost do źródeł, dzwonek powiadomień.

Tryb specjalisty: eksplorator całej bazy (pełnotekstowe wyszukiwanie, filtry, sortowanie, zapisane zapytania), karta wpisu (zakresy, aliasy, odnośniki, KEV, EPSS, CWE, „kogo dotyczy u mnie”), karta paczki (historia podatności), składniki projektu z eksportem CycloneDX, rejestr zaakceptowanych ryzyk, statystyki, źródła i licencje, ruch wychodzący, dziennik, samokontrola, mapa MCP, podłączanie agentów, ustawienia. Paleta poleceń pod `Ctrl+K`.

Wygląd: identyfikacja HEXART (ciemny motyw domyślny, jasny do wyboru), własna ikona aplikacji. Wszystkie teksty przez słownik. Nic nie wystaje poza ekran przy 1280×720 i na telefonie. Aktualizacje na żywo przez SSE.

## 10. Komendy

```
czujka daemon              demon na pierwszym planie (tak uruchamia go autostart)
czujka start | stop | status
czujka open [--print]      panel w przeglądarce (z jednorazowym kodem; --print wypisuje adres)
czujka scan [ścieżka]      skan folderu; kod wyjścia 1, gdy bramka projektu nie przechodzi (z któregokolwiek powodu)
czujka check <ekosystem> <nazwa> [wersja]
czujka update [źródło]     pobierz dane teraz
czujka doctor              samokontrola; kod wyjścia 1 przy błędzie
czujka connect [klient|--all] [--http] [--rules] [--dry-run]    podłącz agenta (kopia zapasowa pliku przed zmianą)
czujka disconnect <klient>
czujka clients             lista agentów MCP na tym komputerze
czujka service install | uninstall | status         autostart i zasobnik
czujka mcp                 most stdio dla klientów MCP
czujka token rotate        nowy token; stary przestaje działać, sesje panelu się kończą
czujka settings get [klucz] | set <klucz> <wartość>   ustawienia przez REST z tokenem (także te, których panel nie zmieni)
czujka tray                ikona w zasobniku Windows (sprawdza skrypt zasobnika i go uruchamia)
czujka version | help
```

Kody wyjścia: 0 w porządku, 1 znaleziska blokujące albo błąd, 2 błąd użycia, 3 demon niedostępny (w tym `daemon.impostor` i `daemon.busy`).

## 11. Budowanie i wydanie

`bun scripts/build.ts` osadza pliki panelu i kompiluje jedną binarkę (`bun build --compile`) dla Windows x64, Linux x64 i arm64, macOS x64 i arm64. Obok binarki plik `SHA256SUMS`. Instalator (`scripts/install.ps1`, `scripts/install.sh`) kopiuje binarkę do katalogu użytkownika, zapisuje jej skrót dla samokontroli i woła `czujka service install`. Bez uprawnień administratora.

## 12. Czego wersja 0.1 nie robi

- Nie naprawia sama. Podaje wersję naprawioną i polecenie, decyzja należy do człowieka albo agenta.
- Nie skanuje kodu źródłowego pod kątem błędów logiki (to robią narzędzia SAST).
- Nie skanuje sieci ani cudzych maszyn.
- Nie wysyła niczego do centrali. Wymiana z Hubem (pobranie przepisów naprawy z Listy Naprawczej) to kolejny etap i też będzie jednokierunkowa.
