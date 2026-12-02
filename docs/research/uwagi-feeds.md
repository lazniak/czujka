# Uwagi modułu feeds do kontraktu (src/core)

Stan: 2 grudnia 2026. Moduł `src/feeds` nie zmienia `src/core`. Poniżej to, co obszedłem lokalnie, i propozycje zmian do decyzji sesji głównej.

## Propozycje zmian kontraktu

1. **`FeedUpdateResult.touchedTruncated: boolean`.** `touchedAdvisories` ma sufit 5000. Pierwszy import npm dotyka setek tysięcy wpisów, więc lista jest ucięta. Dziś silnik musi sam zgadywać: gdy `touchedAdvisories.length === 5000` albo `added + changed + removed > touchedAdvisories.length`, powinien zrobić pełne `rematch()` zamiast przyrostowego.
2. **`advisory_fts`: rowid.** Kolumna `id` jest `UNINDEXED`, więc kasowanie po `id` skanuje cały indeks (przy npm to minuty). Feeds ustawia `rowid` wiersza FTS na 63-bitowy skrót wyhash z `id` (`ftsRowid()` w `src/feeds/osv-store.ts`) i kasuje po `rowid`. Czytelnicy (silnik) dalej używają kolumny `id`; nie wolno im polegać na `rowid`. Propozycja na migrację 2: tabela FTS z `content=''`/`contentless_delete=1` albo kolumna `fts_rowid` w `advisory`.
3. **`FeedsModule.ensureEcosystems()` zwraca tylko włączone.** Ekosystemy z `auto: false` (Debian, Ubuntu) nie są włączane; feeds zapisuje zdarzenie `feed` / `feed.needs_user_consent` z `{feedId}`. Propozycja: zwracać `{ enabled: string[]; needsConsent: string[] }`, żeby `ScanSummary` mógł to pokazać bez czytania dziennika.
4. **`update(feedId, { acceptDrop })`.** Bezpiecznik `feed.mass_drop` blokuje także `force`. Brakuje ścieżki „użytkownik widzi spadek i go akceptuje”. Propozycja: opcja `acceptDrop: true` tylko z panelu, z wpisem w dzienniku.
5. **`SourceInfo.kind: "feed" | "licence"` i `parent`.** `sources()` zwraca źródła z hostami (`osv`, `kev`, `epss`, `eol`, `cwe`, `euvd`, `nvd`, `cve`) oraz rodziny licencji OSV (`osv-ghsa`, `osv-pypa`, `osv-rustsec`, `osv-go`, `osv-mal`, …, `osv-other`) z pustym `hosts`. Panel rozróżnia je dziś po prefiksie `osv-`. Pole `kind` uprości stronę „Źródła i licencje”.
6. **Fabryka z opcjami.** `createFeeds(core, opts?)`: drugi, opcjonalny parametr (`outbound`, `defs`) służy tylko testom. Dodatkowe eksporty z `src/feeds/index.ts`: `licenceForAdvisory(id)`, `idFamily(id)`, `recomputeEol(db, now)`, `feedDefs()`.
7. **Tabela `euvd`.** Wypełniane są tylko `euvd_id` i `cve_id` (dump mapowania). Reszta kolumn zostaje pusta w 0.1, bo hurtowy dostęp do rekordów EUVD to ok. 4 300 zapytań stronicowanych bez żądań warunkowych.
8. **NVD i CVE List V5.** Brak tabel w schemacie, więc w 0.1 są tylko wpisami `SourceInfo` (`optional`, `hosts: []`, strażnik odmawia ruchu). Adapter NVD wymaga tabeli (np. `nvd_cve(cve_id, cvss, cwe, cpe JSON)`) w migracji 2.

9. **Rozmiar i szybkość bazy (pomiar niżej).** `advisory` jako `WITHOUT ROWID` z dużym `details` jest nieefektywne (SQLite zaleca `WITHOUT ROWID` tylko dla małych wierszy); zwykła tabela daje −70 MB na samym npm. `advisory_fts` trzyma kopię `summary` i `details` (`advisory_fts_content` 324 MB). Wersja bez treści (`content=''`, `contentless_delete=1`) albo `content='advisory'` oszczędzi ok. 25% pliku. Sam zapis FTS to ok. 40% czasu importu.

## Pomiar (2 grudnia 2026, ta stacja, Bun 1.4.4, baza na dysku, WAL)

| Feed | Rekordy | Pobranie | Czas pierwszego importu |
|---|---|---|---|
| osv:npm | 233 465 | 223 MB | 203 s (pobranie 9 s, skróty 23 s, zapis 171 s) |
| osv:PyPI | 27 143 | 38 MB | 34 s |
| pozostałe 9 ekosystemów domyślnych | 36 295 | 49 MB | 58 s łącznie |
| EPSS | 416 103 | 2,9 MB | 3,8 s |
| KEV, EOL, CWE | 1 810, 9 496, 1 477 | 7 MB | 3,7 s łącznie |

Razem pierwsze pełne pobranie domyślnych źródeł: ok. 5 min, baza 1,26 GB (advisory 392 MB, FTS 627 MB, affected 86 MB), cache pobrań 306 MB (sufit `cache.maxMb`). Kolejne przebiegi: 304 albo odczyt 256 kB z `modified_id.csv` (npm: 0,4 MB, poniżej sekundy).

## Odstępstwa od ARCHITEKTURA §5.2 (do wpisania w dokument)

- **Jedna transakcja.** Do 25 000 zmienionych rekordów zapis idzie w jednej transakcji razem z dowiązaniami i usunięciami. Powyżej (pierwszy import dużego ekosystemu) zapis idzie partiami po 5 000 w osobnych transakcjach z oddaniem pętli zdarzeń między nimi, żeby panel i MCP odpowiadały. Każdy rekord jest atomowy, usunięcia i stan `feed_state` są zapisywane dopiero po udanym przejściu wszystkich partii, a przerwany import powtarza się tanio (porównanie skrótów). Szczegóły w `importOsvZip()`.
- **Bezpiecznik masowego zniknięcia** działa, gdy ubyło ponad 30% i co najmniej 10 rekordów (mały feed 3 → 2 to nie awaria).
- **Przyrost OSV.** `modified_id.csv` per ekosystem jest potwierdzony (posortowany malejąco). Feeds czyta tylko górne 256 kB (`Range`), a przy ≤ 200 zmianach pobiera pojedyncze `<ID>.json`. Pełny zrzut co najmniej raz na 7 dni (wychwytuje rekordy usunięte ze zrzutu). Zrzutu głównego `all.zip` feeds nie używa nigdy.
- **Wyłączenie feedu** zostawia jego dane w bazie (nadal prawdziwe). Feedy usunięte z listy (np. Wolfi) są przy starcie wyłączane.
- **Migawka i wycofanie** (ARCHITEKTURA §4, `paths.snapshots`) nie są zrobione w 0.1. Ochronę dają: bezpiecznik, walidacja i zapis transakcyjny.

## Drobne decyzje lokalne

- `affected.fixed`: sortowanie naturalne (`localeCompare` z `numeric`), nie według schematu wersji (schematy są w skanerze). Silnik i tak liczy `fixedVersion` przez `isAffected()`.
- `advisory.summary`: gdy rekord nie ma `summary` (Debian, PYSEC), feeds bierze pierwsze zdanie z `details` (do 300 znaków).
- Severity: `database_specific.severity` (GHSA) ma pierwszeństwo, potem CVSS 3.x z wektora, potem tekstowe `Ubuntu`; `MAL-*` zawsze `critical`. Sam CVSS v4: wektor zapisany, `cvss_score` puste.
- EPSS: `touchedAdvisories` tylko dla CVE, które przekroczyły progi 0,1 albo 0,5 (inne zmiany nie zmieniają priorytetu).
- KEV: żądanie warunkowe tylko `If-Modified-Since` (silny ETag CISA zależy od kodowania i daje 200).
- `Outbound.fetch()` buforuje ciało (domyślnie do 64 MB) i loguje dokładną liczbę bajtów; duże pliki idą przez `download()`. Nagłówki od adapterów tylko z listy: `if-none-match`, `if-modified-since`, `accept`, `range`.
