# Uwagi modułu engine do kontraktu

Stan: 2 grudnia 2026. Propozycje zmian w `src/core` (nie wprowadzone, engine obchodzi je lokalnie) oraz decyzje interpretacyjne, które warto potwierdzić w ARCHITEKTURA.md.

## Propozycje zmian kontraktu

1. **`EngineModule.removeIgnore(id, ruleId, package?, actor)`**. API.md ma `DELETE /projects/:id/ignores/:ruleId`, a kontrakt nie. Obejście dla warstwy HTTP: `getProject` → odfiltrowanie `guidelines.ignores` → `setGuidelines`. Engine poprawnie wtedy otwiera znaleziska ignorowane przez usuniętą regułę.
2. **`listEol(q)` i `listKev(q, …)`**. API.md ma `GET /eol` i `GET /kev`, kontrakt nie ma metod. Zapisane zapytania (`/saved-queries`) też nie mają metod.
3. **Jawne pole źródła statusu w `finding`**. Engine trzyma w `evidence` pola wewnętrzne: `advisories` (wszystkie wpisy scalonej grupy), `ids` (id i aliasy), `ignoredBy` (`guidelines` albo `user`). Lepiej: kolumna `status_source` i tabela `finding_advisory(finding_id, advisory_id)` z indeksem (dziś `affectsMe`, `localHits` i `getAdvisory().local` liczą przez `json_each` po wszystkich znaleziskach, co przy dużych instalacjach będzie wolne).
4. **`minSeverity`**. Engine niczego nie filtruje (zgodnie z zadaniem). Warstwa MCP filtruje po `ProjectStatus.project.guidelines.minSeverity`. Jeśli ma to być pole w odpowiedzi, propozycja: `Finding.belowMinSeverity?: boolean`.
5. **`PackageCheck.severity` dla wyniku czystego** to `"unknown"`, bo `Severity` nie ma wartości „brak”. Propozycja: `Severity | null`.
6. **Kody powiadomień zbiorczych**. Pierwszy skan i seria (ponad 5 naraz) dają jedno powiadomienie z tym samym kodem (`finding.new_p1`, `finding.new_p2`, `finding.escalated`, `finding.overdue`), `findingId: null`, `params.count` i `params.summary` (`first_scan` albo `burst`). Pojedyncze znaleziska z serii zapisują się jako przeczytane (znaczniki deduplikacji). Panel i platforma powinny to rozpoznawać po `params.summary`.
7. **`AdvisorySearch.total`** jest liczony z sufitem 100 000 (zapytanie `count(*)` z `LIMIT`). Panel powinien pokazać „100 000+”. Propozycja: pole `Page.totalCapped?: boolean`.
8. **`AdvisorySearch.kev: false`** engine czyta jako „tylko spoza KEV”, a nie „bez filtra”. Panel nie powinien wysyłać `false` domyślnie.

## Decyzje interpretacyjne (do potwierdzenia)

- **Reguły konfiguracji w tabeli priorytetów**: waga `high` i `critical` → P3, reszta → P4. Wiersze o wadze (krytyczna, wysoka, internet, EPSS) dotyczą tylko podatności.
- **EOL**: po końcu wsparcia waga `high`, „kończy się w 90 dni” (`eol_soon`) waga `low` i P4. `fixedVersion` znaleziska EOL to najnowsze wydanie najnowszego wspieranego cyklu.
- **`dueAt` przy eskalacji** liczone dosłownie: `firstSeen` + dni nowej klasy. Znalezisko z P4 sprzed roku, które trafi do KEV, jest od razu przeterminowane (powiadomienie `finding.overdue` w zadaniu godzinowym). Alternatywa: liczyć od chwili eskalacji.
- **`rematch` może nadać `fixed`**, gdy po zmianie danych (np. wycofany wpis, poprawiony zakres) dopasowanie przestaje coś widzieć. Agent i człowiek nadal nie mogą nadać `fixed` ręcznie. Wyniki reguł konfiguracji zmienia tylko skan.
- **Status `acknowledged`** liczy się jako nierozwiązany: świeci, blokuje bramkę commita, liczy się do terminów. Bramkę odblokowuje tylko `ignored` (z powodem i datą) albo naprawa.
- **Powrót znaleziska po naprawie** (regresja) liczy się jako nowe: `firstSeen` = teraz, nowy termin.
- **KEV dla aplikacji systemowych**: dopasowanie słów producenta i produktu w nazwie programu, tylko wpisy KEV z ostatnich 365 dni (starsze prawie zawsze są załatane przez aktualną wersję i zalewały listę). Jedno znalezisko na parę (program, producent/produkt), zawsze `needs_review`.
- **Paczki systemowe**: ekosystem z wydaniem (`Debian:12`, `Ubuntu:22.04`, `Alpine:v3.18`) zapisany w `component.ecosystem`; dopasowanie tylko do wpisów tego wydania albo bez wydania.
- **Windows w EOL**: cykle endoflife.date (`11-24h2-w`) nie mają prefiksu zgodnego z `osVersion` (`10.0.26100`), więc system Windows na razie nie dostaje znaleziska EOL. Potrzebne mapowanie numeru kompilacji na cykl po stronie skanera (`InventoryItem.version`).
- **Feed OSV ekosystemu** engine szuka w `FeedsModule.list()` po `sourceId === "osv"` i `label === <ekosystem>` (albo `id === "osv:<ekosystem>"`).
- **`feed.finished`**: zaktualizowane źródło `eol*` albo pusta lista `touchedAdvisories` → pełne ponowne dopasowanie; w pozostałych przypadkach zawężone do paczek, których dotyczą zmienione wpisy (CVE z KEV i EPSS rozwiązywane przez aliasy).
- **Pole `_internal`** (niewyliczalne) na obiekcie silnika daje testom dostęp do zadań tła (`hourly`, `watchTick`, `expireStatuses`, `flushRematch`). Nie jest częścią kontraktu.
