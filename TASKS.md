# Czujka: zadania

Format: `- [ ] opis` + skąd wiemy. Zajęcie zadania: dopisz `claimed_by: <sesja>` i wypchnij jako pierwszy commit gałęzi.

## Odłożone świadomie w wersji 0.1

- [x] Adaptery NVD (feedy JSON 2.0) i CVE List V5. Źródła zarejestrowane jako opcjonalne, wyłączone. Wymagają tabel w schemacie. Źródło: raport agenta źródeł, `docs/research/uwagi-feeds.md`. (Runda 5: schemat 7, `cve_info` i `cve_cpe`, oba źródła domyślnie wyłączone; uzupełniają CVSS i CWE, CPE tylko w `check_technology` jako `needs_review`. Nie uruchomione jeszcze na żywych serwerach NVD i GitHub.)
- [x] Migawka bazy publicznej przed podmianą i wycofanie jednym kliknięciem. Dziś chroni transakcja i bezpiecznik masowego zniknięcia. (Runda 5: dziennik cofania przed aktualizacją, `czujka db rollback --yes`, REST i panel; tylko człowiek, bez narzędzia MCP.)
- [x] Import EPSS (416 tys. wierszy) idzie w jednej transakcji i zatrzymuje pętlę zdarzeń na ok. 4 s raz dziennie. Pociąć na kroki albo przenieść do osobnego procesu. (Runda 5: import w kawałkach po 5000 z tabelą pośrednią i atomową zamianą, najdłuższa przerwa ok. 113 ms przy 400 tys. wierszy.)
- [x] Rozmiar bazy: ok. 1,1 GB po pełnym imporcie, z czego większość to opisy złośliwych paczek npm i ich kopia w indeksie pełnotekstowym. Rozważyć FTS bez kopii treści (`content=''`) i krótsze opisy MAL. (Runda 5: indeks bez własnej kopii tekstu (schemat 6), opisy MAL do 320 znaków; baza 100 tys. wpisów 477 MB do 351 MB po VACUUM.)
- [x] Opcja „zaakceptuj spadek liczby rekordów” dla bezpiecznika masowego zniknięcia (runda 4: `czujka update <źródło> --accept-shrink --yes` i `acceptShrink` w REST; `--force` nadal go nie omija, narzędzi MCP do tego nie ma).
- [x] Pole `touchedTruncated` w wyniku aktualizacji źródła (lista zmienionych wpisów ma sufit 5000). (Runda 5: pole w wyniku, w `feed.updated` i `FeedInfo`; przy obciętej liście silnik dopasowuje wszystko od nowa, wcześniej gubił wpisy ponad 5000.)
- [x] Zdarzenie `scan.progress`, żeby panel pokazywał procent skanu. (Runda 5: fazy walk, files, match, store, do 4 zdarzeń na sekundę, pasek w widoku projektu.)
- [x] Skan `bun.lock` narzędzi deweloperskich w samokontroli `deps.own` (dziś tylko puste `dependencies`). (Runda 5: przy uruchomieniu ze źródeł; binarka przechodzi z powodem `own_lock_binary`.)
- [x] Windows: mapowanie numeru kompilacji systemu na cykl endoflife.date, żeby „Sprawdź komputer” zgłaszał koniec wsparcia systemu. (Runda 5: `windowsCycle()` z edycjami E, W, LTSC, IoT i Windows Server.)
- [x] `build.gradle`: tylko proste deklaracje. `pom.xml`: rodzic czytany wyłącznie lokalnie. YAML bez kluczy złożonych. (Runda 5: częściowo, `settings.gradle` include rozwijane, składnia sprawdzana, repozytoria dają notę; deklaracje dynamiczne nadal tylko jako ostrzeżenie.) (Runda 6: wersje z `gradle.properties` modułu i folderów nad nim. Zostaje z założenia: wersje dynamiczne (`1.+`, `latest.release`) i liczone w kodzie skryptu rozstrzyga tylko `gradle.lockfile`; rodzic `pom.xml` z repozytorium nie jest pobierany, bo Czujka nie pobiera nic dla projektu. YAML z kluczem złożonym (`? `) daje `manifest.parse_failed`. Wszystkie te przypadki dają ostrzeżenie i niepełny skan, nie fałszywe „czysto”.)
- [x] Wykrywanie literówek w nazwach paczek (typosquatting) względem listy popularnych paczek. Dziś tylko znane wpisy MAL. (Runda 5: nota `name.lookalike` z lokalnych danych, bez nowej listy; nie blokuje. Fałszywe podpowiedzi na 749 prawdziwych lockfile'ach: 0 po dostrojeniu. Ograniczenie: podróbka popularnej paczki bez wpisów i spoza projektów nie dostaje podpowiedzi.)
- [ ] Wpis w oficjalnym rejestrze MCP (`server.json`, uwierzytelnienie DNS dla `io.hexart/czujka`).
- [x] CI w Gitea Actions: `bun run check`, test „tylko `outbound.ts` woła `fetch`”, budowanie binarek, `SHA256SUMS`. (Runda 5: `.gitea/workflows/ci.yml`. Na Linuksie przeszło 11 grudnia 2026; zadanie Windows anulowane w kolejce, sprawdzane lokalnie. Plik nie trafia do publicznej paczki źródeł. Uwaga: gałąź `agent/jolly-bose/czujka-ci` ma własny `ci.yml` i odpala Windows tylko na main, przy scaleniu wybrać jeden.)
- [ ] Podpis wydań (minisign albo Sigstore) i klucz publiczny w repo.
- [x] `security.txt` i klucz PGP do zgłoszeń (`docs/BEZPIECZENSTWO.md` §4). (Runda 5: `.well-known/security.txt`. Klucz PGP czeka na właściciela, patrz niżej.)

## Po przeglądzie bezpieczeństwa z 2 grudnia 2026

Źródło: `docs/research/przeglad-bezpieczenstwa-1.md`. Tabela stanu poprawek jest na końcu tamtego pliku.

- [x] S-17: bezpiecznik masowego zniknięcia porównuje z poprzednim stanem, więc da się go obejść etapami. Porównywać z maksimum z 30 dni. (Runda 4: szczyt z 30 dni i strata skumulowana, granica: do 30% w 30 dni przechodzi.)
- [ ] Przegląd zewnętrzny przez niezależną firmę przed wdrożeniem w administracji.
- [x] Drugi przebieg przeglądu po rundzie poprawek: sprawdzić każdy z 18 punktów od nowa, atakiem z raportu. (Zrobiły to przeglądy 2, 3 i 4.)
- [x] Trzeci przegląd (2 grudnia 2026): `docs/research/przeglad-bezpieczenstwa-3.md`, 8 nowych ustaleń T-01 do T-08, poprawione w rundzie 3.
- [x] Czwarty przegląd (2 grudnia 2026): `docs/research/przeglad-bezpieczenstwa-4.md`, 29 nowych ustaleń U-01 do U-29, poprawione w rundzie 4. Stan: `docs/research/runda-4-stan-poprawek.md`. Atak na zbudowanej binarce nie był zrobiony (patrz niżej).
- [x] Utwardzanie folderów na Windows sprawdzić na prawdziwym `icacls`, także dla folderu cache poza katalogiem danych. (Runda 4: testy na prawdziwym `icacls` w `test/security/round4-http.test.ts`, przegląd 4 na polskim Windows. Inne wersje językowe i domena: patrz niżej.)
- [x] Skaner, granice po rundzie 4: `go.work use`, Gradle `include`, Composer `path`, `Package.resolved kind: registry` nierozwijane; plik blokad wprost w katalogu menedżera paczek nieczytany; `.hg`/`.svn` w repo gita nieprzeglądane. (`setup.py` zamknęła runda 4: nie jest czytany jako lista, zawsze ostrzega poza zaślepką.) (Runda 5: `go.work use`, Gradle `include`, Composer `path` rozwijane; `Package.resolved kind: registry` ostrzega; plik blokad wprost w `node_modules` czytany; `.hg`/`.svn` daje notę.)
- [x] `czujka scan` i skan z panelu: złożyć bramkę z projektami w środku tak jak MCP (dziś tylko bramka jednego projektu). (Runda 5: jedna funkcja `src/engine/composite.ts` dla MCP, REST, panelu i CLI.)
- [x] Wyścig między sprawdzeniem ścieżki a jej użyciem (S-13): otwierać uchwyt i sprawdzać ścieżkę uchwytu. (Runda 5: `readVerifiedFile` i `openVerifiedDir` w `src/core/localpath.ts`, patrz U-16.)
- [x] Skan w osobnym wątku (Worker), żeby duży projekt nie zatrzymywał odpowiedzi panelu i MCP. (Runda 5: Bun Worker na każdy skan i check_config, przerwa pętli zdarzeń 1 ms zamiast 168 ms; działa w skompilowanej binarce.)
- [x] Kontrola SHA-256 archiwum z cache przed importem. (Runda 4: przed importem i przy odpowiedzi 304, niezgodność to `feed.cache_tampered`; skrót zapisują też aktualizacje przyrostowe.)
- [x] Wersja bezpieczna z tej samej gałęzi wydań (np. 4.2.x zamiast 5.x), gdy wpis podaje poprawki dla kilku gałęzi. (Runda 5: głębokość gałęzi per ekosystem, stare zachowanie, gdy wpis podaje jedną gałąź.)
- [x] Sonda katalogów pomijanych (`vendor/`, `build/`, `target/`) schodzi 3 poziomy. Plik blokad głębiej nie jest widziany. (Runda 5: do 8 poziomów z limitem 2000 wpisów; po limicie nota `scan.probe_shallow`.)
- [ ] Ekosystemy bez publicznych danych (CocoaPods, JSR, Conan, vcpkg): dziś zamykają bramkę do decyzji człowieka. Dodać źródła, gdy powstaną.
- [x] Wyjątek bramki dla ekosystemu i pominięcie pliku są bezterminowe. Dodać datę przeglądu jak przy akceptacji ryzyka. (Runda 5: `src/engine/review.ts`, `reviewBy`, najwyżej 180 dni, po terminie wyjątek przestaje działać.)
- [ ] Podpis skryptu zasobnika (`tray.ps1`) albo zastąpienie go kodem w binarce, żeby nie zależeć od polityki wykonywania PowerShella.

## Po czwartym przeglądzie (2 grudnia 2026)

Źródło: `docs/research/przeglad-bezpieczenstwa-4.md`. Stan poprawek ustalenie po ustaleniu: `docs/research/runda-4-stan-poprawek.md`.

- [x] Piąty przegląd: poprawki rundy 4 sprawdzili testami tylko ich autorzy. Atak na nie, w tym powtórzenie ataków z raportu nr 4 na zbudowanej binarce, z instalatorem i autostartem (czwarty przegląd ich nie uruchamiał). Skrypty dowodowe czwartego przeglądu leżą poza repozytorium i nadają się na testy regresji. (Runda 5: `docs/research/przeglad-bezpieczenstwa-5.md`, agent spoza autorów poprawek, ataki na zbudowanej binarce. Przegląd 4 powtórzony: 21 z 30 zamkniętych, 6 częściowych, 3 niepowtórzone. Nowe: V-01 i V-02 wysokie naprawione, V-08 naprawione, reszta w osobnej rundzie poprawek.)
- [ ] Przeglądy na Linuksie i macOS (czwarty przegląd tylko na Windows 11), z dowiązaniami symbolicznymi (`symlinkSync` dawał `EPERM`), prawdziwym udziałem SMB, drugim kontem i prawdziwymi pip, npm, bundler, mix, Maven, Cargo.
- [x] Stan „wycofane przez źródło” i tabela `advisory_tombstone`: dziś wpis, który zniknął ze źródła po przyjętym spadku, zamyka znaleziska z powodem `advisory.changed` (zapis w dzienniku), a człowiek nie widzi osobnego stanu. (Runda 5: tabela `advisory_tombstone` (schemat 5), powód `advisory.withdrawn` widoczny w REST, MCP i panelu.)
- [x] U-11, folder cache, co zostaje: okno do 10 minut między kontrolami przed pobraniem, wyścig między sprawdzeniem a użyciem, odrzucanie folderów z ponad 2000 wpisów, utwardzanie sprawdzone tylko na polskim Windows. Dodać test ponownej kontroli folderu przed pobraniem (`feed.cache_insecure`). [do potwierdzenia z autorami poprawek: pełna lista] (Runda 5: szybka kontrola przed każdym pobraniem i odczytem, folder `feeds` przypięty na czas przebiegu, kontrola deskryptora pobieranego pliku; limit 2000 liczy tylko własne pliki, obce dają ostrzeżenie; listing ACL w Base64 UTF-8, testy z niemieckim i angielskim wyjściem. Zostaje: zmiana praw przez uprawnione konto w trakcie zapisu widoczna dopiero przy pełnej kontroli, najwyżej 10 minut; brak testu w domenie AD.)
- [x] U-13, co zostaje: `Gemfile` z `eval_gemfile`, `gemspec`, pętlą albo zmienną w miejscu nazwy, `mix.exs` z `@ver`, `dependency_overrides` w pubspec i adres w zmiennej w `Package.swift` są pokrywane przez plik blokad bez porównania nazw. Plik blokad z co najmniej jedną paczką pokrywa lokalny folder spoza korzenia bez sprawdzania, czy go wymienia. (Runda 5: `eval_gemfile` i `gemspec` czytane, zmienna, pętla i `eval` dają `manifest.unsupported opaque:N`; `mix.exs` z `@ver`, `dependency_overrides` porównywane z plikiem blokad; folder lokalny poza korzeniem pokryty tylko, gdy plik blokad go nazywa.)
- [x] U-16, co zostaje: wyścig między sprawdzeniem ścieżki a jej użyciem (S-13), dysk zmapowany na udział nierozpoznany bez `bun:ffi`, prawdziwy udział SMB niesprawdzony, brak testu odmowy ścieżki udziału dla `czujka tray --home`. (Runda 5: najpierw otwarcie, potem sprawdzenie prawdziwej ścieżki uchwytu; korzeń przypięty na czas skanu. Zostaje: listowanie folderów w walk.ts po ścieżce, POSIX bez przypięcia korzenia, prawdziwy udział SMB niesprawdzony.)
- [x] U-19, co zostaje: zawartość folderu za dowiązaniem (git zatwierdza dowiązania, CI na Linuksie za nimi idzie) nie jest skanowana. `scan.reparse_point` i `file.device_name` są tylko informacyjne i nie zamykają bramki. (Runda 5: dowiązanie w środku korzenia skanowane raz, bez pętli; na zewnątrz `scan.link_outside` zamyka bramkę; `file.device_name` daje skan niepełny. Brak testu nazw urządzeń, bo Windows ich nie tworzy.)
- [x] U-20, co zostaje: obce rejestry są oznaczane tylko w `requirements.txt`. Dodać noty dla `.npmrc`, `.yarnrc.yml`, `bunfig.toml`, `resolved` w `yarn.lock`, rejestru w `Cargo.lock`, `[patch]` w Cargo, `source` w `Gemfile`, `hosted` w pubspec, `<repository>` w Mavenie i `override-dependencies` w uv. (Runda 5: noty dla `.npmrc`, `.yarnrc.yml`, `bunfig.toml`, `yarn.lock`, `Cargo.lock`, `[patch]`, `Gemfile`, pubspec, Maven, uv.)
- [x] U-15, co zostaje: linki `https` w odpowiedziach MCP nie są ograniczone do hostów źródeł. Usterka bez wagi bezpieczeństwa: własne kody serwera w `check_packages` (`no_clean_version`) lądują w ogranicznikach i tracą objaśnienie (`src/mcp/index.ts`, `text.ts`). (Runda 5: własne kody poza ogranicznikami z objaśnieniem; linki spoza listy hostów w osobnym polu `otherLinks`.)
- [x] U-29, kod bez zmian. Pozostałe punkty: (Runda 5: wszystkie sześć punktów poprawione.)
  - harmonogram samokontroli od 600 godzin przepełnia licznik czasu (walidacja API chroni do tygodnia),
  - test ruchu wychodzącego nie łapie `globalThis.fetch`, `Bun.fetch`, `node:dns`, dynamicznego importu ani adresów w CSS i HTML,
  - powód akceptacji ryzyka przechodzi jako naprzemienne znaki,
  - do dziennika nie trafiają wywołania nieznanego narzędzia, `tools/list` i `resources/read`,
  - `dpkg-query`, `rpm` i `sw_vers` idą przez `PATH`,
  - zepsuty `go.mod` i `build.gradle` oraz puste pliki blokad yarn, requirements i Cargo dają ciche PASS.
- [x] U-06: heurystyka czasów plików daje PASS, gdy czas pliku cofnięto po zapisie (`cp -p`, `tar x`, `rsync -t`). (Runda 5: odcisk treści (rozmiar i hash) plus ctime po starcie skanu.)
- [x] U-07: zwykła kopia bez tego samego `origin` (skopiowany folder, inny remote) dostaje ustawienia domyślne. (Runda 5: kopia rozpoznana po odciskach plików i nazwie folderu dziedziczy ustawienia tylko w stronę ostrzejszą; kopia z od razu zmienionym plikiem blokad nie jest rozpoznana.)
- [x] U-22: parser YAML ma budżet węzłów, ale jest synchroniczny. Dotyczy go zadanie „Skan w osobnym wątku” z poprzedniej sekcji. (Runda 5: Bun Worker na każdy skan i check_config, przerwa pętli zdarzeń 1 ms zamiast 168 ms; działa w skompilowanej binarce.)
- [x] Bramka złożona z projektami w środku w `czujka scan` i w skanie z panelu jak w MCP (sprawdzone 2 grudnia 2026: `POST /api/v1/projects/:id/scan` i `czujka scan` nadal zwracają bramkę jednego projektu). (Runda 5: patrz wyżej, `composite.ts`.)
- [x] Fałszywe alarmy nowych reguł rundy 4 ocenić na prawdziwych repozytoriach: `setup.py` z argumentami, `setup_requires`, `-e ../shared` w monorepo, conda w `.venv`, `packages/**` w repozytorium z ponad 5000 folderów, `${prop}` z profilu w `pom.xml`. Wszystkie dają ostrzeżenie zamykające bramkę, a człowiek ucisza je przyciskiem „Pomiń ten plik”. (Runda 5: 481 repozytoriów; `setup.py` z 22 ostrzeżeń w 14 repo zostały 4 prawdziwe, reszta reguł 0 trafień. Zostaje ok. 990 `manifest.unsupported` dla `ports/*/vcpkg.json` w repo vcpkg: do pominięcia w panelu.)
- [x] Wyjątki bezterminowe bez daty przeglądu: `blockAt: never`, wykluczenia ścieżek, wyłączone reguły, minimalna waga. Dziś data przeglądu jest tylko dla ekosystemu i pominiętego pliku. (Runda 5: `blockAt: never`, wykluczenia, wyłączone reguły i minimalna waga mają datę przeglądu; istniejące dostały dziś + 90 dni.)

## Do sprawdzenia na żywych systemach

- [ ] Linux: usługa `systemd --user` z utwardzeniem, `notify-send`, wpis `.desktop`. Ubuntu i Fedora.
- [ ] macOS: LaunchAgent, powiadomienia przez `osascript`.
- [ ] Klienci MCP ze ścieżkami niezweryfikowanymi na żywo: opencode, Zed, Roo Code, LM Studio, Antigravity, Continue.
- [ ] Pisemne potwierdzenia licencji: OSV (agregat), Debian Security Tracker, ENISA EUVD, FIRST EPSS. Źródło: `docs/research/zrodla-licencje.md`.

## Kierunek (po demo)

- [ ] Pobieranie przepisów naprawy z Listy Naprawczej Rządowego Hubu (jednokierunkowo, jak pozostałe źródła).
- [ ] Rządowe lustro danych: osobne paczki dla źródeł share-alike (Ubuntu, Alpine).
- [x] Hook `PostToolUse` dla Claude Code: automatyczne `check_config` i `check_packages` po edycji manifestu. (Runda 5: `czujka hook claude-code` sprawdza edycje manifestów i konfiguracji, rejestracja w `docs/KLIENCI.md`.)

## Po integracji rundy 4 (2 grudnia 2026)

- [x] Lista projektów (`GET /api/v1/projects`, `/overview`) nie zwraca `stale`: ekran startowy panelu może pokazać zielone światło dla projektu, którego pliki zmieniły się po skanie. Stan nieaktualny widać dopiero na stronie projektu. Policzyć `stale` tanio dla listy albo oznaczać „nie sprawdzono”. (Runda 5: `stale` true, false albo null w liście; null i stale nigdy nie są zielone.)
- [x] Instrukcje serwera MCP (`src/mcp/content.ts`) nie wymieniają nowych powodów bramki (`project.stale`, `source.vanished`). Są w opisach narzędzi. (Runda 5.)
- [x] Dwa testy czasowe (`match.test.ts` 5000 składników, `hostile.test.ts` przerwa w pętli zdarzeń) padają pod obciążeniem maszyny, same przechodzą. Uniezależnić od obciążenia. (Runda 5: porównanie z kalibracją i czasem procesora, przechodzą przy 96 procesach obciążenia.)
- [x] Instalator Windows: gdy klient AI trzyma `czujka mcp`, stara binarka jest odsuwana na bok (`czujka.exe.old-*`) i klient używa jej do restartu. Dodać w panelu informację „klient działa na starej wersji”. (Runda 5: zdarzenie `mcp.old_bridge` i powiadomienie w panelu z nazwą klienta.)
- [x] `scripts/i18n-lint.ts` liczy cudzysłowy: szablon z `${…}` albo backtick w komentarzu myli mu parzystość. Przepisać na tokenizer. (Runda 5: tokenizer w `scripts/js-scan.ts`.)
- [x] Test `czujka tray --home` ze ścieżką udziału sieciowego i test ponownej kontroli folderu cache przed pobraniem (`feed.cache_insecure`). (Runda 5.)
- [x] Test końcowy w prawdziwej przeglądarce dla `czujka open` i zasobnika (Chrome, Firefox, Edge). Do 2 grudnia 2026 wejście z pliku przekierowania było odrzucane jako cross-site i nikt tego nie złapał, bo testy i przegląd używały `open --print`. (Runda 5: `bun run test:e2e`, Chrome i Edge 3/3, Firefox nieuruchomiony, bo nie jest zainstalowany; test łapie stary błąd logowania.)

## Po piątym przeglądzie

- [x] V-19: archiwum zip z milionem wpisów. Dziś chroni TLS i sprawdzony hash źródła; właściwa poprawka to sprawdzanie układu archiwum porcjami w czytniku zip. Opis: `docs/research/przeglad-bezpieczenstwa-5.md`. (Zrobione: czytanie katalogu zip porcjami po 40 ms, limity wpisów per klasa źródła, odrzucenie złych nazw, duplikatów i nakładających się wpisów; 1 mln wpisów blokuje pętlę najwyżej ok. 87 ms.)
- [x] U-08, reszta: folder z `.git` wewnątrz pomijanego katalogu (np. `vendor/lib` z plikiem blokad) daje tylko informacyjne `scan.nested_repo`. Czytanie go dałoby fałszywe alarmy z każdego worktree i submodułu. (Zrobione: repo w środku pomijanego katalogu rozpoznane jako worktree, submoduł albo wkopiowane; submoduły i wkopiowane są czytane. Zostaje: prawdziwy `git worktree add vendor/lib` albo ręcznie podrobiony link zwrotny w `.git/worktrees/` nadal ukrywa plik blokad.)
- [x] Poprawki rundy 5 (V-03 do V-21) sprawdzone na binarce tylko dymnie (V-04, hook po edycji); pełne powtórzenie ataków na binarce przy następnym przeglądzie. (Zrobione: sekcja 6 przeglądu 5, 54 kontrole PASS, 1 FAIL niski (V-05b) poprawiony.)
- [x] S-13: folder znikający w trakcie skanu daje ogólny błąd wewnętrzny (`ENOENT` ze `statSync`) zamiast `path_changed`. Skan zawodzi bezpiecznie, ale komunikat nie mówi, co się stało. Przegląd 5, sekcja 6.5. (Zrobione: `scan.path_refused` z powodem `path_changed`, folder nieistniejący przy wywołaniu to `project.path_not_found`.)
- [x] NVD: plik z ponad 30% złych rekordów kończy się `feed.invalid_records`, ale poprawne rekordy z tego pliku są już zapisane. Zapisywać dopiero po sprawdzeniu udziału złych rekordów. Przegląd 5, sekcja 6.5. (Zrobione: dwa przebiegi, pierwszy tylko sprawdza; to samo dla listy CVE.)
- [x] V-16, reszta: złośliwy klient z wieloma różnymi wersjami daje po jednym powiadomieniu na wersję. Dodać limit powiadomień `mcp.old_bridge` na klienta. Przegląd 5, sekcja 6.5. (Zrobione: najwyżej 3 powiadomienia na klienta i 20 na demona na dobę, reszta tylko w dzienniku.)
- [x] Regresja po V-19: czytnik zip odrzucał dwukropek w nazwie wpisu, więc całe źródła AlmaLinux, Red Hat i Rocky Linux (`RHSA-2019:0975.json`) kończyły się `zip.bad_name` i zostawały na starych danych. (Zrobione: dwukropek dozwolony poza literą dysku, test na trzech źródłach.)
- [ ] Test czasowy EPSS (`test/feeds/epss.test.ts`, import 400 tys. wierszy) pada czasem na zajętej maszynie: przerwa w pętli zdarzeń 136 do 189 ms przy limicie 150 ms (15 grudnia 2026, procesor zajęty w około 57%). Skrócić porcję importu albo liczyć limit z czasem procesora, jak w `hostile.test.ts`.
