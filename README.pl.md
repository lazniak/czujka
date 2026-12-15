# Czujka

Lokalny strażnik podatności dla agentów kodujących.

English version: [README.md](README.md).

Czujka działa w tle na Twoim komputerze. Trzyma lokalną kopię publicznych baz podatności i porównuje ją z tym, czego używają Twoje projekty. Odpowiada agentowi kodującemu przez MCP oraz Tobie w panelu w przeglądarce: czy to, czego używasz, ma znaną wadę i co z tym zrobić.

Wersja 0.0.1a (alfa). Licencja MIT. Autor: HEXART Sp. z o.o., Paweł Łaźniak.

## Stan projektu

- Wersja 0.0.1a: alfa, prototyp.
- Za nami pięć wewnętrznych przeglądów bezpieczeństwa i 17 punktów samokontroli.
- Brak niezależnego audytu. Potrzebujemy go.
- Sprawdzona na Windows 11 x64. Linux i macOS nie były testowane na żywych systemach.
- To nie jest certyfikowany środek ochrony.
- Wynik „czysto” znaczy „brak znanych wpisów”, a nie „bezpieczne”.
- Powstała w czynie społecznym, bez zlecenia i bez roszczeń do zamówienia.
- Licencja MIT. Jedyny warunek to podanie autorstwa.
- Zgłaszanie luk: [SECURITY.md](SECURITY.md). Licencje składników: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Dla kogo

- Dla programisty, który pracuje z agentem kodującym (Claude Code, Codex, Cursor, Gemini CLI i inne) i chce, żeby agent sprawdzał paczki, zanim je doda.
- Dla zespołu, który chce mieć jedno światło: czy w projekcie jest coś pilnego.
- Dla osoby nietechnicznej, która ma zobaczyć w panelu zdanie „co zrobić” i link do źródła, bez czytania identyfikatorów.
- Dla organizacji, która potrzebuje narzędzia, które nie wysyła nic o jej projektach na zewnątrz.

## Zasada: Czujka wie o lukach, nie o ludziach

Na zewnątrz wychodzą wyłącznie żądania pobrania całych, publicznych plików. Te same pliki pobiera każdy użytkownik na świecie. Nazwa paczki, wersja, ścieżka projektu ani wynik skanu nie opuszczają komputera. Dopasowanie robi się lokalnie, w SQLite.

Serwer słucha tylko na `127.0.0.1`. Nie ma telemetrii, raportów o błędach ani konta.

## Co potrafi

- **Lokalne bazy.** 23 źródła włączone od instalacji: 19 ekosystemów OSV.dev (GHSA, PYSEC, RUSTSEC, GO, złośliwe paczki MAL i inne, w tym Alpine, Rocky Linux, AlmaLinux i Red Hat), CISA KEV, FIRST EPSS, endoflife.date i MITRE CWE. Wszystkie mają jasną licencję. Wyłączone, włącza tylko człowiek w panelu: bazy Debiana i Ubuntu oraz ENISA EUVD. Skan niczego nie włącza i niczego nie dociąga, więc zestaw pobieranych danych nie zdradza, w czym piszesz.
- **Skaner projektów.** Czyta lockfile i manifesty: npm (także `deno.lock`), PyPI, crates.io, Go, Maven, NuGet, Packagist, RubyGems, Hex, Pub, SwiftURL (`Package.resolved`), CocoaPods (`Podfile.lock`), GitHub Actions oraz pliki środowisk (`Dockerfile`, `.nvmrc`, `.python-version`, `.tool-versions`, `global.json` i inne). Nazwy plików rozpoznaje bez względu na wielkość liter. Katalogi pomijane (`vendor/`, `build/`, `dist/`, `target/` i podobne) przegląda po nazwach plików do 3 poziomów w głąb i czyta znalezione tam lockfile. Tylko czyta. Niczego nie uruchamia ani nie instaluje. Znany format, którego nie umie przeczytać (np. `bun.lockb` bez `bun.lock`, `conan.lock`, `vcpkg.json`, `setup.py` bez listy obok), zgłasza ostrzeżeniem i uznaje skan za niepełny.
- **117 reguł konfiguracji** w 11 obszarach: Docker, Compose, GitHub Actions, sekrety, npm, Python, SSH, nginx, Kubernetes, Terraform, ogólne. Każda ma wagę i link do zalecenia (CIS, OWASP, dokumentacja producenta). Sekret jest zgłaszany z typem i nazwą zmiennej, nigdy z wartością.
- **Sprawdzenie komputera.** System, środowiska uruchomieniowe z `PATH` i zainstalowane programy: koniec wsparcia i wpisy KEV. Dopasowanie po nazwie producenta jest heurystyką i zawsze ma etykietę „do weryfikacji”.
- **Priorytety P1 do P4** z terminami 3, 14, 60 dni i „przy aktualizacji”. Każde znalezisko niesie listę powodów.
- **Bramka przed commitem.** Każdy powód zamknięcia jest nazwany w odpowiedzi: `findings` (otwarte znaleziska w klasie `blockAt` albo wyższej, domyślnie P1), `scan.failed` (skan się nie udał), `scan.incomplete` (skan nie przeczytał wszystkiego), `data.missing` (brak danych dla ekosystemu projektu), `source.vanished` (zniknął plik z paczkami, które miały otwarte znaleziska; potwierdza tylko człowiek), `project.stale` (pliki zmieniły się od skanu) oraz `project.nested` i `project.enclosing` (blokuje projekt w środku albo wokół). Panel, CLI i agent dostają tę samą odpowiedź. Wyjątki od bramki mają datę przeglądu i po niej przestają działać. Agent kodujący po zmianie plików woła `scan_project`: stan sprzed zmiany nie daje mu przejścia. Cisza nie znaczy „czysto”: plik, którego Czujka nie czyta, i ekosystem bez publicznej bazy zamykają bramkę. Projekt może ustawić własny próg. `blockAt: never` wyłącza tylko powód `findings`.
- **Paczka złośliwa to zawsze P1**, także gdy projekt nie podaje dokładnej wersji.
- **Wytyczne projektu** i akceptacja ryzyka: powód i data końca, najdalej 180 dni. Zmiany trafiają do dziennika z autorem. Agent przez MCP może wytyczne tylko zaostrzać. Nie zaakceptuje paczki złośliwej, znaleziska P1 ani całej reguły konfiguracji, a resztę najwyżej 5 razy na projekt na dobę, z powodem co najmniej 20 znaków. Każda taka akceptacja daje człowiekowi powiadomienie.
- **Panel w przeglądarce** w dwóch trybach: prosty (jedno światło, lista „co zrobić”) i specjalisty (eksplorator bazy, karta wpisu, karta paczki, eksport CycloneDX 1.6, ruch wychodzący, dziennik, samokontrola). Polski i angielski, ciemny i jasny motyw, paleta poleceń `Ctrl+K`.
- **Serwer MCP:** 14 narzędzi (w tym zlecenia wdrożeń z panelu), 3 prompty, 3 zasoby. Dwa transporty (HTTP i most stdio), dwie epoki protokołu. Opis: [docs/MCP.md](docs/MCP.md).
- **Podłączanie agentów jedną komendą** dla 24 klientów: [docs/KLIENCI.md](docs/KLIENCI.md).
- **REST API** dla panelu i CLI: [docs/API.md](docs/API.md).
- **Samokontrola** z 17 testami, w tym z kanarkami, czyli paczkami o znanej odpowiedzi (Log4Shell, lodash, event-stream, requests).
- **Powiadomienia systemowe** i autostart (Windows: zadanie Harmonogramu i zasobnik, Linux: `systemd --user`, macOS: LaunchAgent).
- **Zero zależności** w działającym programie. Tylko Bun i jego moduły wbudowane.

## Szybki start

Potrzebujesz [Bun](https://bun.sh).

### Budowanie z kodu i instalacja

```
bun install
bun scripts/build.ts --target bun-windows-x64
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

Na Linuksie i macOS:

```
bun install
bun scripts/build.ts --target bun-linux-x64
sh scripts/install.sh
```

Inne cele budowania: `bun-linux-arm64`, `bun-darwin-x64`, `bun-darwin-arm64`. Bez `--target` skrypt buduje wszystkie. Wynik trafia do `dist/` razem z plikiem `SHA256SUMS`.

Instalator nie wymaga uprawnień administratora. Kopiuje program do katalogu użytkownika, zapisuje jego skrót SHA-256 (sprawdza go samokontrola), dodaje katalog do `PATH`, instaluje autostart i uruchamia demona.

Pierwsze pobranie obejmuje 23 źródła. Na komputerze deweloperskim baza po pobraniu ma około 1,1 GB (stan z 2 grudnia 2026). Potem Czujka pobiera przyrosty, a pełny zrzut każdego ekosystemu OSV co najmniej raz na 7 dni.

### Uruchomienie deweloperskie

```
bun install
bun src/cli/main.ts daemon
```

Demon działa na pierwszym planie i słucha na `http://127.0.0.1:47650`. W drugim terminalu używasz `bun src/cli/main.ts <komenda>`.

### Panel

```
czujka open
```

Komenda otwiera panel w przeglądarce z jednorazowym kodem logowania (128 bitów, 60 sekund, jedno użycie). Adres panelu to `http://127.0.0.1:47650`. Panel nie używa ciasteczek: sesja to sekret w pamięci karty (`sessionStorage`), który wygasa po 12 godzinach bez ruchu i najpóźniej po 7 dniach.

## Podłącz agenta jedną komendą

```
czujka clients
czujka connect claude-code
```

`czujka clients` pokazuje, których agentów Czujka widzi na tym komputerze i jak je podłącza. `czujka connect` dopisuje wpis do konfiguracji agenta i robi kopię zapasową pliku. Zmienia tylko własny wpis `czujka`. Potem uruchom agenta ponownie.

- `czujka connect --all` podłącza wszystkich wykrytych agentów.
- `--dry-run` pokazuje, co zostałoby zapisane, i niczego nie zmienia.
- `--rules` dopisuje krótką stałą regułę do pliku instrukcji agenta (tam, gdzie klient ma taki plik).
- `--http` wybiera transport HTTP zamiast domyślnego mostu stdio. Wpis zawiera wtedy token, więc komenda ostrzega i (Linux, macOS) ustawia plikowi prawa tylko dla właściciela. Po `czujka token rotate` takie wpisy trzeba utworzyć od nowa.
- `czujka disconnect <klient>` usuwa wpis.

Domyślny jest most stdio (`czujka mcp`). Nie wymaga kopiowania tokenu do cudzych plików konfiguracyjnych. Szczegóły i konfiguracja ręczna: [docs/KLIENCI.md](docs/KLIENCI.md).

## Pierwsze sprawdzenie

```
czujka check npm lodash 4.17.20
```

Prawdziwe wyjście z działającego demona deweloperskiego (2 grudnia 2026):

```
Podatne: lodash 4.17.20 (npm). Trafienia: 4.

Identyfikator        Waga    KEV  EPSS  Naprawa  Źródło
GHSA-35jh-r3h4-6jhm  high         21%   4.17.21  https://github.com/advisories/GHSA-35jh-r3h4-6jhm
GHSA-r5fr-rjxr-66jc  high         3%    4.18.0   https://github.com/advisories/GHSA-r5fr-rjxr-66jc
GHSA-29mw-wpgm-hmr9  medium       7%    4.17.21  https://github.com/advisories/GHSA-29mw-wpgm-hmr9
GHSA-xxjr-mmjv-4gpg  medium       2%    4.17.23  https://github.com/advisories/GHSA-xxjr-mmjv-4gpg
Bezpieczna wersja: 4.18.0
```

Kod wyjścia to 1, więc komendy możesz użyć w skrypcie. Cały projekt sprawdzisz tak:

```
czujka scan D:\code\moj-projekt
```

Czujka zarejestruje folder, przeskanuje go i wypisze otwarte znaleziska. Kod wyjścia 1 oznacza, że bramka przed commitem nie przechodzi, z któregokolwiek z pięciu powodów. Wypisane zdanie mówi, z którego.

W repozytorium jest projekt pokazowy [demo/sklep-demo](demo/sklep-demo/README.md), od 7 grudnia 2026 po naprawie wszystkich znalezisk (wersja celowo podatna: commit `c238082`). Nie uruchamiaj go i nie wdrażaj.

## Komendy

| Komenda | Co robi |
|---|---|
| `czujka daemon [--port N]` | Demon na pierwszym planie. Tak uruchamia go autostart. |
| `czujka start` | Uruchamia demona w tle. |
| `czujka stop` | Zatrzymuje demona. |
| `czujka status` | Stan demona, projektów, źródeł i autostartu. |
| `czujka open [--print]` | Otwiera panel w przeglądarce. `--print` tylko wypisuje adres. |
| `czujka scan [ścieżka] [--confirm-vanished]` | Skanuje folder (domyślnie bieżący). Kod 1, gdy bramka blokuje. `--confirm-vanished` potwierdza, że plik z ostrzeżenia `source.vanished` zniknął na stałe. |
| `czujka check <ekosystem> <nazwa> [wersja]` | Sprawdza jedną paczkę. Kod 1 dla podatnej albo złośliwej. |
| `czujka update [źródło] [--force] [--no-wait] [--accept-shrink --yes]` | Pobiera dane teraz. `--accept-shrink` przyjmuje spadek liczby rekordów jednego źródła (najpierw pokazuje powód, wykonuje z `--yes`). |
| `czujka doctor` | Samokontrola. Kod 1 przy błędzie. |
| `czujka connect [klient\|--all] [--http] [--rules] [--dry-run]` | Podłącza agenta. |
| `czujka disconnect <klient>` | Odłącza agenta. |
| `czujka clients` | Lista agentów MCP na tym komputerze. |
| `czujka service install\|uninstall\|status` | Autostart i zasobnik. |
| `czujka mcp` | Most stdio dla klientów MCP. |
| `czujka hook claude-code` | Wstawia czekające zlecenia wdrożeń do sesji Claude Code, a po każdej edycji sprawdza zmienione manifesty i konfiguracje. Rejestracja: [docs/KLIENCI.md](docs/KLIENCI.md). |
| `czujka db snapshots`, `czujka db rollback [--yes]` | Lista migawek zrobionych przed aktualizacjami danych i cofnięcie ostatniej aktualizacji. Bez `--yes` tylko pokazuje, co zrobi. |
| `czujka token rotate` | Wymienia token dostępu. Stary przestaje działać od razu, a wszystkie sesje panelu, bilety i strumienie się kończą. Panel otwórz od nowa (`czujka open`). |
| `czujka settings get [klucz]`, `czujka settings set <klucz> <wartość>` | Czyta i zmienia ustawienia z tokenem. Tylko tędy da się wyłączyć `mcp.requireToken`. |
| `czujka tray` | Ikona w zasobniku Windows. Uruchamia ją wpis autostartu. |
| `czujka version` | Wersja programu. |
| `czujka help` | Pomoc. |

Opcje wspólne: `--json` (wynik dla maszyn), `--no-color`, `--help`. Język komunikatów wybiera `CZUJKA_LANG` (`pl` albo `en`), potem ustawienia systemu.

Kody wyjścia: 0 w porządku, 1 znaleziska blokujące albo błąd, 2 błąd użycia, 3 demon niedostępny. Przed wysłaniem tokenu CLI sprawdza, czy na porcie odpowiada prawdziwy demon (dowód HMAC). Gdy odpowiada inny program, kończy kodem 3 i niczego mu nie wysyła. Gdy demon jest tylko zajęty, ponawia próbę 3 razy co 200 ms.

## Ważniejsze ustawienia

Zmieniasz je w panelu (Ustawienia), komendą `czujka settings set` albo przez `PATCH /api/v1/settings`.

| Ustawienie | Domyślnie | Znaczenie |
|---|---|---|
| `feeds.autoUpdate` | włączone | Wyłączone oznacza pracę bez sieci. Program działa na ostatnich danych i mówi, ile mają lat. |
| `scan.autoRescan` | włączone | Ponowny skan projektów po zmianie danych. |
| `scan.watchMinutes` | 5 | Co ile minut sprawdzać zmiany lockfile (0 wyłącza). |
| `mcp.requireToken` | włączone | MCP po HTTP wymaga tokenu. Wyłączysz to tylko z tokenem w ręku: `czujka settings set mcp.requireToken false`. Sesja panelu dostaje odmowę (`403 settings.token_required`). Wyłączaj tylko na komputerze jednego użytkownika. |
| `mcp.maxDetailChars` | 1200 | Do ilu znaków przycinany jest opis podatności przekazywany agentowi. |
| `selfcheck.everyHours` | 24 | Rytm samokontroli, od 1 do 168 godzin. |
| `notify.os`, `notify.minPriority` | włączone, P2 | Powiadomienia systemowe. |
| `cache.dir`, `cache.maxMb`, `cache.maxAgeDays` | domyślny folder, 2048 MB, 30 dni | Folder, limit rozmiaru i wieku pobranych archiwów. |

Dane trzyma folder użytkownika: na Windows `%LOCALAPPDATA%\HEXART\Czujka`, na Linuksie `~/.local/share/czujka`, na macOS `~/Library/Application Support/Czujka`. Zmienia go `CZUJKA_HOME`.

## Skąd dane

| Źródło | Co daje | Licencja w skrócie |
|---|---|---|
| OSV.dev, zrzuty per ekosystem | Podatności paczek i złośliwe paczki | Zależy od źródła rekordu: CC0, CC-BY 4.0, Apache-2.0, MIT, BSD, CC-BY-SA 4.0 |
| CISA KEV | Luki wykorzystywane w atakach | CC0 1.0 |
| FIRST EPSS | Prawdopodobieństwo wykorzystania luki | Wolne w użyciu, atrybucja mile widziana |
| endoflife.date | Koniec wsparcia środowisk i systemów | MIT |
| MITRE CWE | Nazwy klas błędów | CWE Terms of Use |
| ENISA EUVD (opcjonalnie) | Mapowanie EUVD na CVE | Bez jawnej licencji danych, zgoda ENISA na powielanie ze wskazaniem źródła |
| NVD (opcjonalnie) | CVSS i CWE dla CVE, CPE do sprawdzania technologii | Domena publiczna. Ten produkt używa danych z API NVD, ale nie jest przez NVD zatwierdzony ani certyfikowany. |
| Lista CVE V5 (opcjonalnie) | Rekordy CVE z ocenami CNA i CISA-ADP | CVE Terms of Use |

Czujka świadomie nie pobiera między innymi Chainguard i Wolfi (CC-BY-NC-ND), SUSE i innych źródeł bez jawnej licencji ani zbiorczego zrzutu OSV. Pełna tabela, noty dosłownie i lista rzeczy do potwierdzenia u wydawców: [docs/ZRODLA-I-LICENCJE.md](docs/ZRODLA-I-LICENCJE.md). To analiza poglądowa, nie opinia prawna.

## Bezpieczeństwo w pięciu punktach

1. **Tylko pętla zwrotna i dowód po obu stronach.** Serwer słucha na `127.0.0.1`. Obcy nagłówek `Host` dostaje 421, obcy `Origin` 403. Dostęp wymaga tokenu (256 bitów, plik tylko dla właściciela) albo sesji panelu. Klient sprawdza serwer, zanim wyśle token: program, który zajął port i nie zna tokenu, go nie dostanie. Folder danych jest utwardzany przy każdym starcie, także pod kątem właściciela plików.
2. **Ruch wychodzący z jednego miejsca.** Tylko HTTPS, tylko GET i HEAD, bez ciała i ciasteczek, tylko hosty z listy danego źródła. Każde żądanie jest w dzienniku widocznym w panelu.
3. **Tekst z baz i z repozytorium to dane, nie polecenia.** Do agenta idzie przycięty, oczyszczony i zamknięty w ogranicznikach `<untrusted_advisory_text>`. Nazwy i ścieżki z repozytorium przechodzą kontrolę kształtu albo też idą w ogranicznikach. W panelu tekst trafia do strony przez `textContent`, a CSP zabrania skryptów inline.
4. **Skaner tylko czyta, a bramka nie milczy.** Nie uruchamia kodu projektu, nie woła menedżerów paczek, nie wychodzi poza korzeń projektu. Plik, którego nie przeczytał, i ekosystem bez danych zamykają bramkę przed commitem. Agent przez MCP może bramkę tylko zaostrzać.
5. **Zero zależności i brak samoaktualizacji kodu.** Aktualizują się dane, nie program. Samokontrola (17 testów) sprawdza m.in. adres nasłuchu, straże HTTP, prawa do folderu danych, spójność bazy, świeżość danych i kanarki. Domyślnie działa co 24 godziny.

Pełny model zagrożeń: [docs/BEZPIECZENSTWO.md](docs/BEZPIECZENSTWO.md). Architektura: [docs/ARCHITEKTURA.md](docs/ARCHITEKTURA.md).

## Ograniczenia

- Czujka zna tylko luki znane publicznie. Luki dnia zerowego nie zobaczy.
- „Czysto” znaczy „brak wpisu w lokalnej kopii baz o podanym wieku”. To nie jest dowód bezpieczeństwa.
- Źródła nie podpisują zrzutów. Autentyczność opiera się na TLS i na kontrolach krzyżowych. Subtelnie sfałszowany wpis przejdzie.
- Dopasowanie programów i systemu do KEV po nazwie producenta jest heurystyką.
- Parsery obejmują popularne formaty, nie wszystkie. Znany format, którego Czujka nie czyta, daje ostrzeżenie i zamyka bramkę. Format, którego Czujka nie zna z nazwy, jest dla niej niewidoczny. Plik lockfile głębiej niż trzy poziomy w katalogu pomijanym (`vendor/`, `build/` i podobnych) też nie jest widziany.
- Projekt z ekosystemem bez publicznej bazy (CocoaPods, JSR) ma bramkę zamkniętą, dopóki człowiek nie wyłączy tego ekosystemu z bramki w panelu. Takiej decyzji agent nie podejmie.
- Czujka nie naprawia sama. Podaje wersję naprawioną, decyzja należy do człowieka albo agenta.
- Nie jest narzędziem SAST: nie szuka błędów logiki w kodzie. Nie skanuje sieci ani cudzych maszyn.
- NVD i lista CVE są wyłączone od instalacji. Po włączeniu (`czujka update nvd --enable`, `czujka update cvelist --enable` albo w panelu) uzupełniają oceny CVSS i CWE, ale same nie tworzą znalezisk dla paczek.
- Konfiguracje agentów oparto na dokumentacji producentów. Nie było jeszcze testu z żywymi klientami.
- Na Windows folder danych (`%LOCALAPPDATA%\HEXART\Czujka`) dostaje przy każdym starcie listę dostępu bez dziedziczenia, a demon sprawdza też właściciela katalogów i plików kluczowych. Samokontrola wykrywa dostęp szerokich grup, ale wpisu dla jednego konkretnego obcego konta nie widzi: usuwa go dopiero utwardzanie przy następnym starcie.
- Czujka chroni przed błędami w zależnościach, nie przed złośliwym kodem działającym na tym samym koncie użytkownika. Agent z dostępem do powłoki na koncie użytkownika może przeczytać plik tokenu i zrobić wszystko, co człowiek. Ograniczenia agenta przez MCP chronią przed jego pomyłką, nie przed kodem na koncie.
- Przeglądy bezpieczeństwa były cztery, wszystkie wewnętrzne i wykonane przez modele AI. To nie jest audyt niezależny. Poprawki czwartego przeglądu sprawdzili testami tylko ich autorzy. Przeglądu zewnętrznego jeszcze nie było.
- Wymiana z Rządowym Hubem (przepisy naprawy) to kolejny etap. W wersji 0.1 Czujka niczego nie wysyła ani nie pobiera z centrali.

## Dokumentacja

- [docs/MCP.md](docs/MCP.md): mapa serwera MCP, narzędzia, przykłady, typowe przebiegi.
- [docs/KLIENCI.md](docs/KLIENCI.md): klienci MCP i konfiguracja ręczna.
- [docs/ZRODLA-I-LICENCJE.md](docs/ZRODLA-I-LICENCJE.md): źródła danych i licencje.
- [docs/API.md](docs/API.md), [docs/ARCHITEKTURA.md](docs/ARCHITEKTURA.md), [docs/BEZPIECZENSTWO.md](docs/BEZPIECZENSTWO.md).
- Angielska wersja tego pliku: [README.md](README.md).

Zgłoszenia błędów bezpieczeństwa: `biuro@hexart.pl`, temat „Czujka: zgłoszenie luki”.

## Licencja

[MIT](LICENSE). Wolno używać, zmieniać i rozpowszechniać w dowolny sposób, także komercyjnie. Jedyny warunek: zachowaj informację o autorstwie (HEXART Sp. z o.o., Paweł Łaźniak).

Czujka powstała w czynie społecznym: bez zlecenia, bez wynagrodzenia i bez roszczeń do zamówienia publicznego. To prototyp. Nie przeszedł niezależnego audytu bezpieczeństwa.

---

HEXART Sp. z o.o., Aleja Zwycięstwa 96/98, 81-451 Gdynia. Sąd Rejonowy Gdańsk-Północ w Gdańsku, VIII Wydział Gospodarczy KRS, KRS 0000863158, NIP 5882462201, REGON 387221630, kapitał zakładowy 5 000 zł.

Tekst napisany z pomocą AI.
