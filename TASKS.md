# Czujka: zadania

Format: `- [ ] opis` + skąd wiemy. Zajęcie zadania: dopisz `claimed_by: <sesja>` i wypchnij jako pierwszy commit gałęzi.

## Odłożone świadomie w wersji 0.1

- [ ] Adaptery NVD (feedy JSON 2.0) i CVE List V5. Źródła zarejestrowane jako opcjonalne, wyłączone. Wymagają tabel w schemacie. Źródło: raport agenta źródeł, `docs/research/uwagi-feeds.md`.
- [ ] Migawka bazy publicznej przed podmianą i wycofanie jednym kliknięciem. Dziś chroni transakcja i bezpiecznik masowego zniknięcia.
- [ ] Import EPSS (416 tys. wierszy) idzie w jednej transakcji i zatrzymuje pętlę zdarzeń na ok. 4 s raz dziennie. Pociąć na kroki albo przenieść do osobnego procesu.
- [ ] Rozmiar bazy: ok. 1,1 GB po pełnym imporcie, z czego większość to opisy złośliwych paczek npm i ich kopia w indeksie pełnotekstowym. Rozważyć FTS bez kopii treści (`content=''`) i krótsze opisy MAL.
- [x] Opcja „zaakceptuj spadek liczby rekordów” dla bezpiecznika masowego zniknięcia (runda 4: `czujka update <źródło> --accept-shrink --yes` i `acceptShrink` w REST; `--force` nadal go nie omija, narzędzi MCP do tego nie ma).
- [ ] Pole `touchedTruncated` w wyniku aktualizacji źródła (lista zmienionych wpisów ma sufit 5000).
- [ ] Zdarzenie `scan.progress`, żeby panel pokazywał procent skanu.
- [ ] Skan `bun.lock` narzędzi deweloperskich w samokontroli `deps.own` (dziś tylko puste `dependencies`).
- [ ] Windows: mapowanie numeru kompilacji systemu na cykl endoflife.date, żeby „Sprawdź komputer” zgłaszał koniec wsparcia systemu.
- [ ] `build.gradle`: tylko proste deklaracje. `pom.xml`: rodzic czytany wyłącznie lokalnie. YAML bez kluczy złożonych.
- [ ] Wykrywanie literówek w nazwach paczek (typosquatting) względem listy popularnych paczek. Dziś tylko znane wpisy MAL.
- [ ] Wpis w oficjalnym rejestrze MCP (`server.json`, uwierzytelnienie DNS dla `io.hexart/czujka`).
- [ ] CI w Gitea Actions: `bun run check`, test „tylko `outbound.ts` woła `fetch`”, budowanie binarek, `SHA256SUMS`.
- [ ] Podpis wydań (minisign albo Sigstore) i klucz publiczny w repo.
- [ ] `security.txt` i klucz PGP do zgłoszeń (`docs/BEZPIECZENSTWO.md` §4).

## Po przeglądzie bezpieczeństwa z 2 grudnia 2026

Źródło: `docs/research/przeglad-bezpieczenstwa-1.md`. Tabela stanu poprawek jest na końcu tamtego pliku.

- [x] S-17: bezpiecznik masowego zniknięcia porównuje z poprzednim stanem, więc da się go obejść etapami. Porównywać z maksimum z 30 dni. (Runda 4: szczyt z 30 dni i strata skumulowana, granica: do 30% w 30 dni przechodzi.)
- [ ] Przegląd zewnętrzny przez niezależną firmę przed wdrożeniem w administracji.
- [x] Drugi przebieg przeglądu po rundzie poprawek: sprawdzić każdy z 18 punktów od nowa, atakiem z raportu. (Zrobiły to przeglądy 2, 3 i 4.)
- [x] Trzeci przegląd (2 grudnia 2026): `docs/research/przeglad-bezpieczenstwa-3.md`, 8 nowych ustaleń T-01 do T-08, poprawione w rundzie 3.
- [x] Czwarty przegląd (2 grudnia 2026): `docs/research/przeglad-bezpieczenstwa-4.md`, 29 nowych ustaleń U-01 do U-29, poprawione w rundzie 4. Stan: `docs/research/runda-4-stan-poprawek.md`. Atak na zbudowanej binarce nie był zrobiony (patrz niżej).
- [x] Utwardzanie folderów na Windows sprawdzić na prawdziwym `icacls`, także dla folderu cache poza katalogiem danych. (Runda 4: testy na prawdziwym `icacls` w `test/security/round4-http.test.ts`, przegląd 4 na polskim Windows. Inne wersje językowe i domena: patrz niżej.)
- [ ] Skaner, granice po rundzie 4: `go.work use`, Gradle `include`, Composer `path`, `Package.resolved kind: registry` nierozwijane; plik blokad wprost w katalogu menedżera paczek nieczytany; `.hg`/`.svn` w repo gita nieprzeglądane. (`setup.py` zamknęła runda 4: nie jest czytany jako lista, zawsze ostrzega poza zaślepką.)
- [ ] `czujka scan` i skan z panelu: złożyć bramkę z projektami w środku tak jak MCP (dziś tylko bramka jednego projektu).
- [ ] Wyścig między sprawdzeniem ścieżki a jej użyciem (S-13): otwierać uchwyt i sprawdzać ścieżkę uchwytu.
- [ ] Skan w osobnym wątku (Worker), żeby duży projekt nie zatrzymywał odpowiedzi panelu i MCP.
- [x] Kontrola SHA-256 archiwum z cache przed importem. (Runda 4: przed importem i przy odpowiedzi 304, niezgodność to `feed.cache_tampered`; skrót zapisują też aktualizacje przyrostowe.)
- [ ] Wersja bezpieczna z tej samej gałęzi wydań (np. 4.2.x zamiast 5.x), gdy wpis podaje poprawki dla kilku gałęzi.
- [ ] Sonda katalogów pomijanych (`vendor/`, `build/`, `target/`) schodzi 3 poziomy. Plik blokad głębiej nie jest widziany.
- [ ] Ekosystemy bez publicznych danych (CocoaPods, JSR, Conan, vcpkg): dziś zamykają bramkę do decyzji człowieka. Dodać źródła, gdy powstaną.
- [ ] Wyjątek bramki dla ekosystemu i pominięcie pliku są bezterminowe. Dodać datę przeglądu jak przy akceptacji ryzyka.
- [ ] Podpis skryptu zasobnika (`tray.ps1`) albo zastąpienie go kodem w binarce, żeby nie zależeć od polityki wykonywania PowerShella.

## Po czwartym przeglądzie (2 grudnia 2026)

Źródło: `docs/research/przeglad-bezpieczenstwa-4.md`. Stan poprawek ustalenie po ustaleniu: `docs/research/runda-4-stan-poprawek.md`.

- [ ] Piąty przegląd: poprawki rundy 4 sprawdzili testami tylko ich autorzy. Atak na nie, w tym powtórzenie ataków z raportu nr 4 na zbudowanej binarce, z instalatorem i autostartem (czwarty przegląd ich nie uruchamiał). Skrypty dowodowe czwartego przeglądu leżą poza repozytorium i nadają się na testy regresji.
- [ ] Przeglądy na Linuksie i macOS (czwarty przegląd tylko na Windows 11), z dowiązaniami symbolicznymi (`symlinkSync` dawał `EPERM`), prawdziwym udziałem SMB, drugim kontem i prawdziwymi pip, npm, bundler, mix, Maven, Cargo.
- [ ] Stan „wycofane przez źródło” i tabela `advisory_tombstone`: dziś wpis, który zniknął ze źródła po przyjętym spadku, zamyka znaleziska z powodem `advisory.changed` (zapis w dzienniku), a człowiek nie widzi osobnego stanu.
- [ ] U-11, folder cache, co zostaje: okno do 10 minut między kontrolami przed pobraniem, wyścig między sprawdzeniem a użyciem, odrzucanie folderów z ponad 2000 wpisów, utwardzanie sprawdzone tylko na polskim Windows. Dodać test ponownej kontroli folderu przed pobraniem (`feed.cache_insecure`). [do potwierdzenia z autorami poprawek: pełna lista]
- [ ] U-13, co zostaje: `Gemfile` z `eval_gemfile`, `gemspec`, pętlą albo zmienną w miejscu nazwy, `mix.exs` z `@ver`, `dependency_overrides` w pubspec i adres w zmiennej w `Package.swift` są pokrywane przez plik blokad bez porównania nazw. Plik blokad z co najmniej jedną paczką pokrywa lokalny folder spoza korzenia bez sprawdzania, czy go wymienia.
- [ ] U-16, co zostaje: wyścig między sprawdzeniem ścieżki a jej użyciem (S-13), dysk zmapowany na udział nierozpoznany bez `bun:ffi`, prawdziwy udział SMB niesprawdzony, brak testu odmowy ścieżki udziału dla `czujka tray --home`.
- [ ] U-19, co zostaje: zawartość folderu za dowiązaniem (git zatwierdza dowiązania, CI na Linuksie za nimi idzie) nie jest skanowana. `scan.reparse_point` i `file.device_name` są tylko informacyjne i nie zamykają bramki.
- [ ] U-20, co zostaje: obce rejestry są oznaczane tylko w `requirements.txt`. Dodać noty dla `.npmrc`, `.yarnrc.yml`, `bunfig.toml`, `resolved` w `yarn.lock`, rejestru w `Cargo.lock`, `[patch]` w Cargo, `source` w `Gemfile`, `hosted` w pubspec, `<repository>` w Mavenie i `override-dependencies` w uv.
- [ ] U-15, co zostaje: linki `https` w odpowiedziach MCP nie są ograniczone do hostów źródeł. Usterka bez wagi bezpieczeństwa: własne kody serwera w `check_packages` (`no_clean_version`) lądują w ogranicznikach i tracą objaśnienie (`src/mcp/index.ts`, `text.ts`).
- [ ] U-29, kod bez zmian. Pozostałe punkty:
  - harmonogram samokontroli od 600 godzin przepełnia licznik czasu (walidacja API chroni do tygodnia),
  - test ruchu wychodzącego nie łapie `globalThis.fetch`, `Bun.fetch`, `node:dns`, dynamicznego importu ani adresów w CSS i HTML,
  - powód akceptacji ryzyka przechodzi jako naprzemienne znaki,
  - do dziennika nie trafiają wywołania nieznanego narzędzia, `tools/list` i `resources/read`,
  - `dpkg-query`, `rpm` i `sw_vers` idą przez `PATH`,
  - zepsuty `go.mod` i `build.gradle` oraz puste pliki blokad yarn, requirements i Cargo dają ciche PASS.
- [ ] U-06: heurystyka czasów plików daje PASS, gdy czas pliku cofnięto po zapisie (`cp -p`, `tar x`, `rsync -t`).
- [ ] U-07: zwykła kopia bez tego samego `origin` (skopiowany folder, inny remote) dostaje ustawienia domyślne.
- [ ] U-22: parser YAML ma budżet węzłów, ale jest synchroniczny. Dotyczy go zadanie „Skan w osobnym wątku” z poprzedniej sekcji.
- [ ] Bramka złożona z projektami w środku w `czujka scan` i w skanie z panelu jak w MCP (sprawdzone 2 grudnia 2026: `POST /api/v1/projects/:id/scan` i `czujka scan` nadal zwracają bramkę jednego projektu).
- [ ] Fałszywe alarmy nowych reguł rundy 4 ocenić na prawdziwych repozytoriach: `setup.py` z argumentami, `setup_requires`, `-e ../shared` w monorepo, conda w `.venv`, `packages/**` w repozytorium z ponad 5000 folderów, `${prop}` z profilu w `pom.xml`. Wszystkie dają ostrzeżenie zamykające bramkę, a człowiek ucisza je przyciskiem „Pomiń ten plik”.
- [ ] Wyjątki bezterminowe bez daty przeglądu: `blockAt: never`, wykluczenia ścieżek, wyłączone reguły, minimalna waga. Dziś data przeglądu jest tylko dla ekosystemu i pominiętego pliku.

## Do sprawdzenia na żywych systemach

- [ ] Linux: usługa `systemd --user` z utwardzeniem, `notify-send`, wpis `.desktop`. Ubuntu i Fedora.
- [ ] macOS: LaunchAgent, powiadomienia przez `osascript`.
- [ ] Klienci MCP ze ścieżkami niezweryfikowanymi na żywo: opencode, Zed, Roo Code, LM Studio, Antigravity, Continue.
- [ ] Pisemne potwierdzenia licencji: OSV (agregat), Debian Security Tracker, ENISA EUVD, FIRST EPSS. Źródło: `docs/research/zrodla-licencje.md`.

## Kierunek (po demo)

- [ ] Pobieranie przepisów naprawy z Listy Naprawczej Rządowego Hubu (jednokierunkowo, jak pozostałe źródła).
- [ ] Rządowe lustro danych: osobne paczki dla źródeł share-alike (Ubuntu, Alpine).
- [ ] Hook `PostToolUse` dla Claude Code: automatyczne `check_config` i `check_packages` po edycji manifestu.

## Po integracji rundy 4 (2 grudnia 2026)

- [ ] Lista projektów (`GET /api/v1/projects`, `/overview`) nie zwraca `stale`: ekran startowy panelu może pokazać zielone światło dla projektu, którego pliki zmieniły się po skanie. Stan nieaktualny widać dopiero na stronie projektu. Policzyć `stale` tanio dla listy albo oznaczać „nie sprawdzono”.
- [ ] Instrukcje serwera MCP (`src/mcp/content.ts`) nie wymieniają nowych powodów bramki (`project.stale`, `source.vanished`). Są w opisach narzędzi.
- [ ] Dwa testy czasowe (`match.test.ts` 5000 składników, `hostile.test.ts` przerwa w pętli zdarzeń) padają pod obciążeniem maszyny, same przechodzą. Uniezależnić od obciążenia.
- [ ] Instalator Windows: gdy klient AI trzyma `czujka mcp`, stara binarka jest odsuwana na bok (`czujka.exe.old-*`) i klient używa jej do restartu. Dodać w panelu informację „klient działa na starej wersji”.
- [ ] `scripts/i18n-lint.ts` liczy cudzysłowy: szablon z `${…}` albo backtick w komentarzu myli mu parzystość. Przepisać na tokenizer.
- [ ] Test `czujka tray --home` ze ścieżką udziału sieciowego i test ponownej kontroli folderu cache przed pobraniem (`feed.cache_insecure`).
- [ ] Test końcowy w prawdziwej przeglądarce dla `czujka open` i zasobnika (Chrome, Firefox, Edge). Do 2 grudnia 2026 wejście z pliku przekierowania było odrzucane jako cross-site i nikt tego nie złapał, bo testy i przegląd używały `open --print`.
