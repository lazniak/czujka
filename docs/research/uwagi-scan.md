# Uwagi modułu skanera do kontraktu (src/core)

Stan: 2 grudnia 2026. Propozycje zmian w `src/core`, których moduł `src/scan` nie wprowadza sam. Do decyzji integratora.

## 1. Ekosystem składników środowiska i obrazów

`Component.ecosystem` dla składników `kind: "runtime" | "os"` wykrytych w plikach (`.nvmrc`, `engines`, `go.mod`, nazwy obrazów) ma wartość `"runtime"`, a dla obrazów (`kind: "image"`) wartość `"container"`. Stałe: `RUNTIME_ECOSYSTEM`, `IMAGE_ECOSYSTEM` w `src/scan/parsers/common.ts`. Nazwa składnika `runtime`/`os` to slug endoflife.date (`nodejs`, `python`, `alpine-linux`, `debian`…), nazwa obrazu to repozytorium bez rejestru domyślnego (`node`, `mcr.microsoft.com/dotnet/aspnet`), wersja obrazu to tag.

Propozycja: przenieść te dwie stałe do `src/core/ecosystems.ts`, żeby silnik i panel nie wpisywały ich ręcznie (inwentaryzacja w silniku używa dziś `"system"`).

## 2. Podwójny koniec wsparcia dla obrazu i środowiska z obrazu

`FROM node:18-alpine` daje trzy składniki: obraz `node` `18-alpine`, środowisko `nodejs` `18` i system `alpine-linux`. Silnik sprawdza koniec wsparcia zarówno dla `kind: "image"` (przez `imageName`), jak i dla `kind: "runtime"`, więc ten sam koniec wsparcia Node 18 może wyjść dwa razy z jednego pliku. Propozycja: silnik pomija sprawdzenie EOL dla `kind: "image"`, gdy z tego samego `sourceFile` przyszło środowisko o tym samym produkcie, albo skaner przestaje wyprowadzać środowisko, gdy nazwa obrazu jest sama aliasem produktu. Wybrałem pierwsze, bo obrazy spoza listy (np. `mcr.microsoft.com/dotnet/aspnet`) dają wartość tylko przez środowisko.

## 3. Brak wagi „info”

`Severity` nie ma poziomu informacyjnego. Reguły opisane w zadaniu jako „informacja” (self-hosted runner, `postinstall` w zależnościach, brak HEALTHCHECK) mają wagę `low`. Propozycja na później: `Severity` z `"info"` albo pole `informational: true` w `ConfigRuleInfo`.

## 4. `checkConfig` bez wyłączonych reguł

`ScannerModule.checkConfig(file, content?)` nie przyjmuje `disabledRules`, więc wytyczne projektu nie działają dla pojedynczego pliku. Funkcja `checkConfigFile(file, content?, disabledRules?)` w `src/scan/scan.ts` już to obsługuje. Propozycja: dodać trzeci, opcjonalny argument do kontraktu.

## 5. Kody błędów i ostrzeżeń skanera

Wyjątki (`CzujkaError`): `scan.path_missing` (404), `scan.path_refused` (400, `data.reason`: `drive_root`, `home_folder`, `not_a_regular_file`), `scan.aborted` (499), `file.too_large` (413, tylko `checkConfig`).

Ostrzeżenia w `ScanResult.warnings` (do słownika panelu): `manifest.parse_failed` (`detail`: `format:powód@linia`), `manifest.include_missing`, `manifest.include_too_deep`, `manifest.parent_unreadable`, `lockfile.missing` (`detail`: liczba zależności bez dokładnej wersji), `file.too_large`, `file.unreadable`, `scan.dir_unreadable`, `scan.limit_files` (dawniej `scan.too_many_files`), `scan.limit_depth` (dawniej `scan.too_deep`), `scan.outside_root`, `scan.rules_capped`, `scan.warnings_capped`. Nowe kody po przeglądzie bezpieczeństwa: sekcja 8. Inwentaryzacja: `inventory.timeout`, `inventory.apps_capped`, `inventory.registry_missing`, `inventory.os_failed`, `inventory.apk_unreadable`.

## 6. `isAffected` dla wersji null

Dla wersji nieznanej `fixedVersion` to najwyższa wersja naprawiona we wpisie (bezpieczny cel aktualizacji dla wszystkich gałęzi), a `matchedRange` opisuje wszystkie zakresy połączone `||`. Dla wersji znanej `fixedVersion` to najniższa naprawiona wyższa od podanej, która sama nie wpada w inny zakres wpisu.

## 7. Windows: kodowanie wyjścia `reg.exe`

`reg.exe` pisze do potoku w stronie kodowej OEM (na polskim systemie CP852). Inwentaryzacja czyta `OEMCP` z rejestru i dekoduje strony 437, 850, 852 i 866. Inne strony OEM dekodowane są jako UTF-8 (polskie znaki mogą wyjść jako `�`).

## 8. Po przeglądzie bezpieczeństwa

Odpowiedź modułu skanera na `docs/research/przeglad-bezpieczenstwa-1.md` (S-01, S-04, S-07, S-08, S-13, część skanera). Zmiany tylko w `src/scan`; silnik, MCP i panel muszą dołożyć swoje (niżej).

### Co zmienione

- **Dopasowanie globów bez wyrażeń regularnych** (`src/scan/glob.ts`, S-07, S-01). Wzorce z `.gitignore` i z `exclude` są kompilowane ręcznie do tokenów i dopasowywane klasycznym algorytmem z jednym punktem powrotu na gwiazdkę (na poziomie znaków i na poziomie segmentów dla `**`), czas O(n·m). Semantyka jak `wildmatch` gita z `WM_PATHNAME`: `*` i `?` nie przechodzą przez `/`, `**` tylko jako cały segment, inne ciągi gwiazdek to jedna gwiazdka, klasy z zakresami, negacją `!`/`^` i nazwami `[:alpha:]`, `\` jako ucieczka, końcowe `/**` wymaga czegoś w środku. Limity: wzorzec 1024 znaki, ścieżka 4096 (dłuższa nigdy nie pasuje), 5000 wzorców na plik. `parseGitignore` i `compileGlob` nigdy nie rzucają: zły wiersz trafia do `problems` (`range_order`, `unterminated_class`, `class_name`, `trailing_backslash`, `too_long`, `nul`, `too_many`). Każde dopasowanie może dostać budżet kroków: `.gitignore` 20 mln kroków na skan, `exclude` 50 mln na spacer. Zmiana zachowania: `exclude` z `**` w środku segmentu (`a**b`) nie przechodzi już przez `/`, a `tests/**` nie pomija samego folderu `tests/`, tylko wszystko w nim (wynik ten sam). Wzorce `*a*a*…ab` wobec 255 liter i `**a**a…b` wobec 4000 znaków: poniżej 1 ms (przed zmianą: sekundy do godzin).
- **`scanPath` nie rzuca z powodu treści plików** (S-01). Każdy `.gitignore`, parser i reguła działa w `try`; wynik parsera jest sprawdzany (składnik z błędnymi polami odpada z `manifest.partial`), scalanie też ma `try` (`scan.merge_failed`). Wyjątki zostają tylko dla samej ścieżki (`path.not_local`, `path.invalid`, `scan.path_missing`, `scan.path_refused`) i dla `scan.aborted`.
- **`.gitignore` nigdy nie ukrywa lockfile'a** (S-08). Spacer w ogóle go nie czyta; służy tylko regule `secrets.env_not_ignored`. Lockfile i manifesty z listy obsługiwanych są czytane zawsze. Komentarz w `scanPath`, test w `test/scan/hostile.test.ts`.
- **Kody niepełnego skanu** (S-08): `INCOMPLETE_WARNING_CODES` i `isIncomplete(result)` z `src/scan/index.ts` (plik `src/scan/incomplete.ts`). Ostrzeżenia z tej listy nigdy nie wypadają przy obcinaniu do 1000 ostrzeżeń.
- **Wyrażenia regularne na treści plików** (S-07). Przegląd i pomiar (każdy parser i reguły na ~200 wrogich wejściach 50k/100k/200k znaków, szukanie wzrostu ponadliniowego). Poprawione: `build.gradle` (leniwe `/\*[\s\S]*?\*\//` przy wielu niedomkniętych `/*` było O(n²), 16 s dla 200 kB; `\s*\(?\s*` po nazwie konfiguracji O(k²) na długim ciągu odstępów), fallback `docker-compose` (`^\s+image` z flagą `m` przechodziło przez końce linii, 17 s dla 200 kB pustych linii), czytnik YAML (`- - - …` w jednej linii i łączenie wielu linii w kolekcji `[...]` lub napisie w cudzysłowie: przeliczanie od początku przy każdej linii, teraz przyrostowo), JSONC (usuwanie przecinka końcowego przebudowywało cały tekst, teraz jedno przejście). Reguły linii pomijają linie dłuższe niż 4000 znaków (było 20 000). Testy z limitem czasu w `test/scan/hostile.test.ts` i `test/scan/glob.test.ts`.
- **Pętla zdarzeń i limit czasu** (pkt 4). `Pacer` w `walk.ts`: co 25 ms `await setImmediate`, sprawdzenie `AbortSignal` przy każdym wpisie katalogu i każdym pliku, twardy limit całego skanu `ScanOptions.timeoutMs` (domyślnie `DEFAULT_SCAN_TIMEOUT_MS` = 120 s). Po limicie skan kończy się wynikiem z ostrzeżeniem `scan.timeout`. Pojedynczy parser jest synchroniczny i nie da się go przerwać w środku; czas jednego pliku ograniczają limity rozmiaru i liniowe parsery. Skan w `Worker` to dalszy krok, gdyby to nie wystarczyło.
- **Ścieżki tylko lokalne** (S-13). `scanPath` (przez `resolveRoot`) i `checkConfig` (gdy czyta z dysku) przepuszczają ścieżkę przez `assertLocalPath` zanim cokolwiek dotknie systemu plików (surowy napis z `\\` lub `//` na początku jest odrzucany jeszcze przed `path.resolve`), a potem przez `resolveLocalPath` (realpath i ponowne sprawdzenie). Spacer nie wchodzi w dowiązania, junction ani inne punkty ponownej analizy (sprawdzenie `lstat` i zgodności `realpath` z oczekiwaną ścieżką), nie otwiera nazw urządzeń Windows (`CON`, `NUL`, `COM1`, `LPT1.txt`, nazwy z kropką lub spacją na końcu). `makeReader` (pliki dociągane przez parsery) ma te same zakazy.
- **Inwentaryzacja w neutralnym miejscu** (S-04). Każdy program startuje w świeżym, pustym folderze w katalogu tymczasowym systemu (`mkdtemp`, 0700, sprawdzony, usuwany po inwentaryzacji), z minimalnym środowiskiem (`neutralEnv()`: `PATH`, `SystemRoot`, `windir`, `TEMP`/`TMP`, `HOME`/`USERPROFILE`, foldery instalacji narzędzi jak `RUSTUP_HOME`, `CARGO_HOME`, `PYENV_ROOT`; plus `LANG=C`, `LC_ALL=C`, `NO_COLOR=1`, `RUSTUP_AUTO_INSTALL=0`, `GOTOOLCHAIN=local`, `DOTNET_CLI_TELEMETRY_OPTOUT=1`, `DOTNET_NOLOGO=1`; bez `RUSTUP_TOOLCHAIN`, `PYENV_VERSION`, `GOFLAGS` i reszty). Programy znajduje własne `resolveProgram` (pomija wpisy względne, bieżący folder i ścieżki sieciowe; na Windows tylko `.exe`/`.com`), `reg.exe` zawsze z `%SystemRoot%\System32`. Sprawdzone na tej stacji: `rust-toolchain.toml` z `path` w folderze roboczym przekierowuje `rustc` bez poprawki, z poprawką wersja jest ta sama co z folderu neutralnego.

### Nowe kody ostrzeżeń (słownik panelu, `scanWarn.<kod>`)

Niepełny skan (`INCOMPLETE_WARNING_CODES`):

| Kod | Znaczenie | `file` / `detail` |
|---|---|---|
| `file.too_large` | lockfile lub manifest ponad limit rozmiaru | plik / bajty |
| `manifest.parse_failed` | parser nie przeczytał pliku | plik / `format:powód@linia` |
| `manifest.unreadable` | lockfile lub manifest nie dał się otworzyć | plik |
| `manifest.link_skipped` | lockfile lub manifest jest dowiązaniem, nie czytamy go | plik |
| `manifest.partial` | parser zwrócił błędne wpisy, odrzucone | plik / liczba |
| `manifest.include_too_deep` | łańcuch `-r` w requirements za głęboki | plik |
| `scan.limit_files` | limit liczby plików | – / limit |
| `scan.limit_depth` | limit głębokości katalogów | pierwszy pominięty folder / limit |
| `scan.dir_unreadable` | folderu nie dało się wylistować | folder / kod błędu |
| `scan.timeout` | limit czasu skanu | pierwszy nieprzeczytany manifest / `walk` albo `unread:<liczba>` |
| `scan.merge_failed` | scalanie wyników zawiodło, brak składników | – |
| `gitignore.invalid` | pominięty wiersz `.gitignore` | plik / `<linia>:<powód>` (powód jak wyżej, `0:unreadable`, `+N` gdy więcej niż 20) |
| `gitignore.too_complex` | dopasowanie `.gitignore` wyczerpało budżet | – |
| `scan.aborted` | (rzucane, nie zwracane; na liście dla porządku) | – |

Informacyjne (skan pełny): `exclude.invalid` (`detail`: indeks wzorca lub `<i>:too_many`), `exclude.too_complex`, `file.device_name`, `file.skipped_large`, `scan.reparse_point`, `scan.outside_root`, `file.unreadable` (plik czytany tylko przez reguły).

Wyjątki: `path.not_local` (400, UNC, `\\?\`, `\\.\`, nazwa urządzenia, strumień, dysk mapowany na udział), `path.invalid` (400).

### Co musi zrobić silnik (i MCP, CLI, panel)

1. Po każdym `scanPath`: `if (isIncomplete(result))` bramka commita jest zamknięta (`blocked: true`) z powodem `scan.incomplete`, niezależnie od znalezisk. Status skanu `partial` nie może dawać PASS. Projekt może to świadomie zaakceptować tylko jak inne ryzyko: z powodem i datą końca.
2. Wyjątek z `scanPath` (poza `scan.aborted` na życzenie użytkownika) też zamyka bramkę (`fail()` nie może liczyć `blocked` ze starych znalezisk, S-01).
3. `blockedLine` w MCP i kod wyjścia CLI: przy niepełnym skanie „BLOCKED: scan incomplete” i lista plików z ostrzeżeń z `INCOMPLETE_WARNING_CODES` (np. „package-lock.json was not read: manifest.parse_failed”), kod wyjścia 1.
4. Panel: teksty dla nowych kodów z tabeli; `scan.too_many_files` i `scan.too_deep` już nie występują.
5. Uwaga do `LIMITS.maxScanDepth` (12, `src/core/config.ts`): głębokie drzewa Javy (`src/main/java/com/firma/…`) łatwo go przekraczają, a teraz to zamyka bramkę. Warto podnieść do ok. 32; koszt jest mały, bo foldery zależności i tak są pomijane.
6. Silnik może przekazać `timeoutMs` (kontrakt `ScannerModule.scanPath` w `src/core/contracts.ts` go jeszcze nie ma; implementacja przyjmuje).

## 9. Runda 2 (przegląd bezpieczeństwa nr 2)

Odpowiedź modułu skanera na `docs/research/przeglad-bezpieczenstwa-2.md` (N-01 część skanera, N-02, N-05, N-14, S-13 część skanera). Zasada: cisza nigdy nie znaczy „czysto”. Plik, który wygląda na listę zależności, jest przeczytany albo daje ostrzeżenie z `INCOMPLETE_WARNING_CODES`.

### Co zmienione

- **Wielkość liter (N-02 a).** `findParser` dopasowuje nazwę i ścieżkę małymi literami na każdym systemie (`Package-Lock.json`, `cargo.lock`, `PIPFILE`, `.GitHub/Workflows/CI.YML`, `DOCKERFILE`). Każdy `ParserDef.match` dostaje nazwę małymi literami. Reguły konfiguracji już porównywały małe litery (`fileInfo`). Dwa pliki różniące się tylko wielkością liter w jednym katalogu (system z rozróżnianiem) są czytane oba.
- **Katalogi pomijane (N-02 b, `walk.ts`).** Bez sondy pomijane są tylko `ALWAYS_SKIP_DIRS`: `node_modules`, `bower_components`, `.venv`, `venv`, `site-packages`, `__pycache__` (zainstalowane zależności opisane lockfile'em wyżej), `.git`, `.hg`, `.svn` (dane VCS) i `.worktrees` (inne checkouty tego samego repozytorium). Pozostałe nazwy z `SKIP_DIRS` (`vendor`, `build`, `deps`, `dist`, `obj`, `target`, `coverage`, `_build`, `.next`, `.cache`, `.tox` …) dostają sondę: same nazwy, bez treści, do `PROBE_LEVELS` = 3 poziomów i `PROBE_MAX_ENTRIES` = 2000 wpisów. Znaleziona lista zależności jest czytana jak każda inna (reguły konfiguracji jej nie czytają). Limit wpisów daje `scan.skipped_dir_not_probed` (niepełny). Sonda płytsza dla katalogów wyjściowych narzędzia, którego plik projektu leży obok: `target/` przy `Cargo.toml`/`pom.xml`, `build/` i `.gradle/` przy Gradle lub `CMakeLists.txt`, `obj/` przy `*.csproj`, `_build/` przy `mix.exs`/`rebar.config`, `.terraform/` przy `*.tf`, `vendor/` przy `go.mod`/`composer.*`/`Gemfile`: 2 poziomy; `deps/` przy `mix.exs`/`mix.lock`: 1 poziom (Mix instaluje tam każdą zależność z jej własnym `mix.lock`). `vendor/modules.txt` (Go) i `vendor/composer/installed.json` nie są listami, które skaner czyta; manifesty pakietów w `vendor/<dostawca>/<pakiet>/` leżą na poziomie 3 i nie są czytane. Skrzynka skopiowana przez `cargo vendor` (obok `.cargo-checksum.json`) nie jest osobnym projektem. Pomiar na repozytoriach w `D:\code` (czujka, hexart-video-edit, myliverec-cast, hexart.system, motion-designer, whisprIILabs, hve-webperf): zero fałszywych `scan.skipped_dir_not_probed`, sondy znalazły prawdziwe lockfile'y (`build/room-tests/package-lock.json`, `vendor/hexcodec/Cargo.lock`). Bez płytszej sondy `target/` Rusta ma 1–42 tys. wpisów na 3 poziomach i każdy projekt Rusta byłby niepełny. Świadoma granica: lockfile na poziomie 3 w `target/` obok `Cargo.toml` (i analogicznie) nie jest widziany.
- **Znane nazwy (N-02 c, `known.ts`).** Jedna tabela `DEPENDENCY_FILE_TABLE` (nazwa małymi literami, ekosystem, `parsed`/`unsupported`/`conditional`, kod ostrzeżenia, pliki pokrywające). Nowe czytniki: `deno.lock` v2–v5 (sekcja `npm` → npm, `jsr` → ekosystem `JSR`), `Package.resolved` v1–v3 (SwiftURL, nazwa z URL repozytorium), `Podfile.lock` (ekosystem `CocoaPods`). Ostrzeżenia: `bun.lockb` (`lockfile.unsupported`, chyba że obok jest `bun.lock` nie starszy), `conan.lock` (`lockfile.unsupported`), `setup.py`, `setup.cfg` (`manifest.unsupported`, chyba że w tym samym katalogu jest przeczytany `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pdm.lock` albo `pyproject.toml` z pakietami), `Gemfile`/`gems.rb` bez `Gemfile.lock`/`gems.locked`, `mix.exs` bez `mix.lock`, `pubspec.yaml` bez `pubspec.lock`, `Package.swift` bez `Package.resolved`, `Podfile` bez `Podfile.lock`, `conanfile.txt`, `conanfile.py`, `vcpkg.json` (zawsze). Plik pokrywający, którego nie dało się przeczytać, nic nie pokrywa. `package.json` z zależnościami bez lockfile'a: bez zmian (zakresy, `lockfile.missing` informacyjne), zob. N-01. `build.gradle(.kts)`: deklaracje, których prosty czytnik nie rozumie (zmienna, wywołanie funkcji), dają `manifest.partial` (`detail`: `declarations:<n>`); `kotlin("x")` jest teraz czytane jako `org.jetbrains.kotlin:kotlin-x`, `project(…)`, `projects.*`, `files(…)`, `libs.*` nie są brakami. Test: każda nazwa z tabeli w mieszanej wielkości liter daje składniki albo ostrzeżenie z listy niepełnych (`test/scan/known.test.ts`).
- **Wpis obejmujący każdą wersję (N-01, `affected.ts`).** Zakres ECOSYSTEM/SEMVER, którego ostatni odcinek nie ma końca (`introduced` bez `fixed`/`last_affected` po nim i bez `limit` innego niż `*`), od `0` daje `affected: true, confidence: "confirmed"` dla każdej wersji składnika: nieznanej, pustej, zakresu, `*`, `latest`. Zakresy OSV są sumą, więc lista `versions` niczego nie zawęża. Wersja składnika będąca zakresem (`>=1.0,<2`, `^2`, `~> 1.2`, `~=1.4`, `1.x`, `1.0 - 2.0`, alternatywy `||`) daje `confirmed`, gdy jej dolna granica leży w otwartym odcinku wpisu (`rangeLowerBound`). Reszta bez zmian (`needs_review`). Silnik musi przekazywać `component.version ?? component.spec`, żeby druga reguła działała.
- **Katalog roboczy inwentaryzacji (N-05, `inventory.ts`).** Pusty katalog `neutral-*` powstaje pod katalogiem `run` Czujki (`InventoryOptions.neutralDirBase`; `createScanner` podaje `core.paths.run`; domyślnie `resolvePaths().run` z `CZUJKA_HOME` albo domyślnego katalogu użytkownika; nigdy `tmpdir()`). Na POSIX baza musi należeć do użytkownika i nie być zapisywalna dla innych (inaczej `chmod 0700` albo odmowa). Przed uruchomieniem czegokolwiek sprawdzane są wszystkie katalogi nad katalogiem roboczym aż do korzenia (`toolchainOverrides`, `TOOLCHAIN_FILES`): `rust-toolchain`, `rust-toolchain.toml` (rustc, cargo), `global.json` (dotnet), `go.work`, `go.mod` (go), `.python-version` (python), `.node-version`, `.nvmrc`, `package.json` z polem `volta` (node), `.ruby-version` (ruby), `.tool-versions` i pliki mise (`mise.toml`, `.mise.toml`, `.config/mise/config.toml` …: każdy program, który jest shimem asdf, mise, Volty albo leży w folderze `shims`). Dotknięta sonda nie startuje, ostrzeżenie `inventory.toolchain_override` (`file`: ścieżka pliku, `detail`: program). Uwaga: globalne pliki w katalogu domowym (`~/.tool-versions`, `~/.config/mise/config.toml`) też się liczą, więc u użytkownika asdf/mise programy-shimy znikną z inwentaryzacji z tym ostrzeżeniem. Bez bezpiecznego katalogu roboczego żaden program nie startuje (`inventory.neutral_dir_failed`). `RUSTUP_TOOLCHAIN` jest ustawiane tylko na domyślny toolchain z `settings.toml` (`RUSTUP_HOME` albo `~/.rustup`), bez uruchamiania rustup i tylko gdy to zwykła nazwa (nie ścieżka); zmienna z otoczenia demona nigdy nie przechodzi. `CARGO_HOME`/`RUSTUP_HOME` zostają użytkownika. Wersja Go jest czytana z `$GOROOT/VERSION` obok programu; `go version` startuje tylko, gdy pliku brak.
- **Sieć w inwentaryzacji (N-14).** `neutralEnv()` dokłada zmienne z tabeli niżej i `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` = `http://127.0.0.1:9` (martwy port: odmowa połączenia od razu), `NO_PROXY` puste; poza Windows także małe litery (`https_proxy` …).
- **S-13 (część skanera).** Spacer i sonda wołają `realpath` tylko na katalogu, który `lstat` uznał za zwykły katalog (nie dowiązanie ani junction), więc dowiązanie do `\\host\udział` w repozytorium jest pomijane bez otwierania. Dysk mapowany jako korzeń skanu i dowiązanie w ścieżce do korzenia odrzuca `resolveLocalPath` w `src/core` (poza tym modułem).

### Nowe kody (słownik panelu, `scanWarn.<kod>`)

Niepełny skan (`INCOMPLETE_WARNING_CODES`):

| Kod | Znaczenie | `file` / `detail` |
|---|---|---|
| `lockfile.unsupported` | znany lockfile w formacie, którego skaner nie czyta (`bun.lockb` bez nowszego `bun.lock`, `conan.lock`) | plik / nazwa małymi literami |
| `manifest.unsupported` | znany manifest z zależnościami, których skaner nie czyta, bez czytelnej listy obok (`setup.py`, `setup.cfg`, `Gemfile`, `mix.exs`, `pubspec.yaml`, `Package.swift`, `Podfile`, `conanfile.*`, `vcpkg.json`) | plik / nazwa małymi literami |
| `scan.skipped_dir_not_probed` | pomijany katalog (`vendor/`, `build/`, `dist/` …) za duży dla sondy nazw | katalog / `entries:2000` |
| `manifest.partial` (nowe użycie) | `build.gradle(.kts)` z deklaracjami, których czytnik nie rozumie | plik / `declarations:<n>` |

Inwentaryzacja (informacyjne, `InventoryResult.warnings`): `inventory.toolchain_override` (plik toolchain nad katalogiem roboczym, program pominięty; `file`: ścieżka, `detail`: program), `inventory.neutral_dir_failed` (nie powstał bezpieczny katalog roboczy, żaden program nie wystartował).

Nowe ekosystemy składników: `JSR` (z `deno.lock`) i `CocoaPods` (z `Podfile.lock`). Żaden kanał OSV ich nie zna; silnik powinien je traktować jak „brak danych dla ekosystemu” (N-10), nie jak „czysto”.

### Sondy inwentaryzacji a sieć (N-14)

Źródła: dokumentacja narzędzi (zmienne opt-out są udokumentowane przez producentów). „Nie” = wywołanie wersji samo nie łączy się z siecią; martwy proxy i tak obowiązuje wszystkie.

| Sonda | Polecenie | Sieć możliwa? | Jak zablokowana |
|---|---|---|---|
| node | `node --version` | nie; shim Volta/asdf/mise mógłby pobrać brakującą wersję | proxy, `MISE_OFFLINE=1`, sonda pominięta przy pliku toolchain nad katalogiem roboczym |
| bun | `bun --version` | nie (raport awarii to tylko link do kliknięcia) | `DO_NOT_TRACK=1`, proxy |
| deno | `deno --version` | niepewne (sprawdzanie aktualizacji Deno) | `DENO_NO_UPDATE_CHECK=1` (udokumentowane), proxy |
| python, python3 | `python --version` | nie | proxy; pominięte przy `.python-version` nad katalogiem |
| java | `java -version` | nie | proxy |
| dotnet | `dotnet --version`, `dotnet --list-runtimes` | tak: telemetria, pierwsze uruchomienie, powiadomienie o workloadach | `DOTNET_CLI_TELEMETRY_OPTOUT`, `DOTNET_SKIP_FIRST_TIME_EXPERIENCE`, `DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE`, `DOTNET_NOLOGO`, `DOTNET_GENERATE_ASPNET_CERTIFICATE=false`, proxy; pominięte przy `global.json` |
| go | odczyt `$GOROOT/VERSION`; `go version` tylko gdy pliku brak | tak, gdy użytkownik włączył telemetrię (`go telemetry on`, upload) albo przełączanie toolchainu | odczyt pliku zamiast programu; `GOTOOLCHAIN=local`, `GOPROXY=off`, `GOTELEMETRY=off` (Go czyta tryb z pliku, więc upload zatrzymuje proxy); pominięte przy `go.work`/`go.mod` |
| rustc, cargo | `rustc --version`, `cargo --version` | nie (rustup nie instaluje bez zgody) | `RUSTUP_AUTO_INSTALL=0`, `RUSTUP_TOOLCHAIN` z `settings.toml`, proxy; pominięte przy `rust-toolchain(.toml)` |
| php | `php --version` | nie (CLI nie czyta `php.ini` z katalogu roboczego) | proxy |
| ruby | `ruby --version` | nie | proxy; pominięte przy `.ruby-version` |
| docker | `docker --version` | nie (klient, bez demona) | proxy |
| git | `git --version` | nie | proxy |
| openssl | `openssl version` | nie | proxy |
| nginx | `nginx -v` | nie | proxy |
| psql | `psql --version` | nie | proxy |
| mysql | `mysql --version` | nie | proxy |
| redis-server | `redis-server --version` | nie | proxy |
| kubectl | `kubectl version --client` | nie (`--client` bez klastra) | proxy |
| terraform | `terraform --version` | tak: HashiCorp Checkpoint | `CHECKPOINT_DISABLE=1`, proxy |
| pwsh | `pwsh --version` | niepewne: telemetria startu, sprawdzanie aktualizacji | `POWERSHELL_TELEMETRY_OPTOUT=1`, `POWERSHELL_UPDATECHECK=Off` (udokumentowane), proxy |
| gcc | `gcc --version` | nie | proxy |
| system (Windows) | `reg.exe query …` (z `%SystemRoot%\System32`) | nie (rejestr lokalny) | proxy |
| system (Linux) | odczyt `/etc/os-release`, `dpkg-query -W`, `rpm -qa`, odczyt bazy apk | nie | proxy |
| system (macOS) | `sw_vers -productVersion` | nie | proxy |

Dodatkowe zmienne ustawiane zawsze (inne programy): `DO_NOT_TRACK=1`, `NEXT_TELEMETRY_DISABLED=1`, `HOMEBREW_NO_AUTO_UPDATE=1`, `HOMEBREW_NO_ANALYTICS=1`, `NPM_CONFIG_UPDATE_NOTIFIER=false`, `NO_UPDATE_NOTIFIER=1`, `PIP_DISABLE_PIP_VERSION_CHECK=1`, `YARN_ENABLE_TELEMETRY=0`, `AZURE_CORE_COLLECT_TELEMETRY=0`, `SAM_CLI_TELEMETRY=0`, `GH_NO_UPDATE_NOTIFIER=1`, `MISE_YES=0`, `DOTNET_ADD_GLOBAL_TOOLS_TO_PATH=false`. Żadna sonda nie została usunięta: dwie „niepewne” (deno, pwsh) mają udokumentowane wyłączniki i martwy proxy.

### Co musi zrobić silnik, demon i dokumentacja

1. `match.ts`: przekazywać `isAffected(eco, c.version ?? c.spec ?? null, entry)` (reguła zakresu z N-01). `public.ts` (zapytanie bez wersji) może brać `confidence` ze skanera zamiast wymuszać `needs_review`.
2. Kontrakt `ScannerModule.inventory(opts?)` w `src/core/contracts.ts`: dopisać `neutralDirBase?: string` (implementacja już przyjmuje; `createScanner` sam podaje `core.paths.run`). Silnik może dalej wołać `scanner.inventory()` bez argumentów.
3. Panel: teksty dla `lockfile.unsupported`, `manifest.unsupported`, `scan.skipped_dir_not_probed`, `inventory.toolchain_override`, `inventory.neutral_dir_failed`; nowe ekosystemy `JSR`, `CocoaPods` (N-10).
4. `KNOWN_DEPENDENCY_FILES` (nazwy małymi literami) i `DEPENDENCY_FILE_TABLE` z `src/scan/index.ts` do dokumentu o obsługiwanych plikach i do testu końcowego (wrogie repozytorium → skaner → silnik → `scan_project` → `BLOCKED`).
5. `docs/BEZPIECZENSTWO.md`: wiersze 43, 70, 109, 112, 140 z sekcji 3 raportu można sprostować po stronie skanera (katalog roboczy w `run`, pliki toolchain nad nim, opt-outy i martwy proxy, ostrzeżenia dla nieznanych formatów).
