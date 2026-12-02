# Uwagi do kontraktu: platforma, CLI, demon, samokontrola

Stan: 2 grudnia 2026. Propozycje zmian w `docs/ARCHITEKTURA.md` i `src/core/contracts.ts` po pracy nad `src/platform`, `src/cli`, `src/selfcheck` i `src/daemon.ts`. Kod działa bez tych zmian; poniższe to porządki i doprecyzowania.

## 1. Fabryki i składanie

- §4 podaje `createEngine(core, feeds, scanner, platform)`, kod silnika ma `createEngine(core, { feeds, scanner, platform })`. Proponuję poprawić tabelę w §4.
- `createSelfCheck(modules, opts)` potrzebuje portu i adresu serwera HTTP, a serwer powstaje po samokontroli. Demon przekazuje go przez `opts.server()` (późne wiązanie). Alternatywa: pole `http?: { port; url }` w `Modules`.
- `createPlatform(core, opts?)` zwraca `PlatformModule` z dodatkami (`env`, `runner`, `service`, `connectors`, `dispose`). Kontrakt się nie zmienia.
- Demon ładuje moduły sąsiadów przez dynamiczny `import()` z dosłowną ścieżką. `bun build --compile` je dołącza, a testy mogą podać atrapy (`DaemonOptions.factories`).

## 2. Zatrzymanie demona

`czujka stop` zapisuje `run/stop.request`; demon sprawdza ten plik co sekundę i zamyka się łagodnie (harmonogramy, silnik, źródła, serwer, baza, `daemon.json`, blokada). Dopiero po 15 s: POSIX `SIGTERM`, potem `SIGKILL`; Windows `taskkill /PID` bez `/F`, potem z `/F`. Powód: `process.kill(pid)` na Windows to twarde `TerminateProcess`, a `taskkill` bez `/F` nie zamyka procesu konsolowego bez okna. Nie trzeba więc wewnętrznego `POST /api/v1/admin/shutdown`. Proponuję dopisać to do §10.

## 3. Autostart

- Windows: zadanie Harmonogramu `Czujka` z XML (`LogonTrigger` dla bieżącego użytkownika, `LeastPrivilege`, `Hidden`, `ExecutionTimeLimit PT0S`, `RestartOnFailure`). Akcja: `conhost.exe --headless czujka.exe daemon`, bo zadanie z `InteractiveToken` pokazałoby okno konsoli. `conhost --headless` jest w Windows 10 1809+ i 11, ale nieudokumentowane. Gdy `schtasks` odmówi (polityka), wpis `Czujka` w `HKCU\...\Run`.
- Zasobnik: wpis `Czujka Tray` w `HKCU\...\Run` uruchamia `app\tray.ps1` (Windows PowerShell 5.1, plik z BOM). Toasty: AppUserModelID `HEXART.Czujka` zarejestrowany w `HKCU\Software\Classes\AppUserModelId` (`DisplayName`, `IconUri`), bez pakietu MSIX.
- Wszystko, co tworzy `install()`, trafia do `<home>/service.json`; `uninstall()` usuwa dokładnie to.
- Linux: `ProtectHome=read-only` zostaje, bo skaner tylko czyta. Zapis wraca przez `ReadWritePaths` na katalog danych (i na cache, gdy leży poza nim). Na systemach bez przestrzeni nazw użytkownika systemd może odrzucić część zabezpieczeń; do sprawdzenia na żywym Ubuntu i Fedorze.
- macOS: `KeepAlive` jako `{ SuccessfulExit: false }`, żeby `czujka stop` (wyjście 0) nie budził demona od razu.

## 4. Samokontrola

- `perms.data_dir` na Windows używa `Get-Acl` i SID (`S-1-1-0`, `S-1-5-32-545`, `S-1-5-11`, `S-1-5-7`, `S-1-5-32-546`) zamiast `icacls`, bo `icacls` drukuje nazwy grup po polsku albo po angielsku. Nikt dziś nie zawęża ACL katalogu `run` na Windows: zabezpieczenie opiera się na dziedziczeniu z `%LOCALAPPDATA%`. Propozycja dla `src/http/auth.ts`: przy tworzeniu tokenu odciąć dziedziczenie na `run` (`icacls run /inheritance:r /grant:r <SID użytkownika>:(OI)(CI)F`).
- `http.guards` oczekuje: obcy `Host` 421, obcy `Origin` 403, brak tokenu 401, `POST /api/v1/logout` bez `X-Czujka` 400 (albo 403), `POST /mcp` bez tokenu 401 (albo 403; pomijane, gdy `mcp.requireToken` wyłączone).
- `binary.hash` czyta `install.json` z katalogu danych (`paths.home`), nie obok binarki. Instalatory zapisują go tam.
- `deps.own` sprawdza osadzony `package.json`. Skan `bun.lock` narzędzi deweloperskich z §7 nie jest zrobiony: to wymaga skanera w samokontroli; proponuję osobny test w CI.
- `canary.lodash` porównuje ten sam wpis w 4.17.20 i 4.17.21, bo nowsze wpisy lodash (2025) trafiają też 4.17.21.

## 5. Powiadomienia

Słownik w `src/platform/notify.ts` zna kody: `finding.new_p1`, `finding.new_p2`, `finding.new_p3`, `finding.malicious`, `finding.overdue`, `finding.risk_expired`, `feed.failed`, `feed.stale`, `feed.mass_drop`, `selfcheck.failed`. Parametry, które wstawia (oczyszczone, przycięte): `project`, `package`, `version`, `id` albo `advisory`, `feed`, `count`. Inny kod daje tekst ogólny. Silnik powinien używać tych nazw parametrów.

## 6. Klienci MCP

- `AgentClient` mógłby mieć pola `mode: "auto" | "snippet"` i `transports`, żeby panel wiedział, gdzie pokazać fragment do wklejenia. Dziś są w `connectors.listDetailed()`.
- `connect()` dla klienta, którego pliku nie da się bezpiecznie zmienić, rzuca `CzujkaError("client.manual", 409, { id, reason, file, snippet })`. Warstwa HTTP powinna oddać `data` panelowi.
- Ścieżki oznaczone w badaniu jako niezweryfikowane (opencode, Zed, Roo Code, LM Studio, Antigravity, Continue) wymagają testu z żywym klientem.

## 7. Komendy (§10)

Do dopisania: `czujka clients`, `connect --dry-run`, `open --print`, `update --no-wait`, `--json` w każdej komendzie i kody wyjścia (0, 1, 2, 3). `czujka daemon` przy działającej już instancji kończy się kodem 0 (autostart i ręczny start nie są błędem).
