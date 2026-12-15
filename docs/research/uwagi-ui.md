# Uwagi panelu do kontraktu API

Autor: agent panelu (`src/ui/**`). Stan na 2026-12-02. Panel działa dziś na mock-serwerze (`bun src/ui/dev/mock-server.ts`, port 47651), który odpowiada dokładnie tak, jak opisuje `docs/API.md`, plus poniższe założenia. Każdy punkt ma propozycję. `docs/API.md` zostaje bez zmian.

## Do decyzji (wpływa na zachowanie)

1. **Domyślny motyw.** Brief panelu: ciemny Onyx domyślnie, jasny z wyboru, `auto` za systemem. `DEFAULT_SETTINGS["ui.theme"]` w `src/core/config.ts` to `"auto"`. Propozycja: zmienić na `"dark"`. Mock już zwraca `"dark"`.
2. **CSP a manifest.** Polityka z ARCHITEKTURA §7 ma `default-src 'none'` bez `manifest-src`, więc przeglądarka zablokuje `/manifest.webmanifest` (instalacja jako aplikacja). Propozycja: dopisać `manifest-src 'self'`. Mock wysyła tę wersję.
3. **Sortowanie `/findings`.** Panel prosi o `sort=priority` i zakłada porządek: priorytet, potem `dueAt` rosnąco (null na końcu), potem `id`. Proszę o zapisanie tego remisu w API.md, bo lista „Najpilniejsze” na starcie na nim stoi.
4. **Postęp skanu.** Szyna ma tylko `scan.started` i `scan.finished`. Panel pokazuje pasek nieokreślony. Propozycja: `scan.progress { projectId, phase: "walk" | "parse" | "match", done, total }`, wysyłany najwyżej co 250 ms.
5. **`feed.progress`.** Panel czyta `{ feedId, phase: "download" | "parse" | "store", done, total }`, gdzie dla `download` są bajty, a dla `parse` i `store` procenty (`total: 100`). Proszę o potwierdzenie albo inne jednostki zapisane w API.md.

## Kształty odpowiedzi

6. **`GET /session`.** Panel zakłada `{ authenticated, version, settings, platform, home }`. Wywołuje go na starcie i po zerwaniu strumienia (401 przełącza na ekran blokady). Proszę o wpis w API.md.
7. **Linki w znalezisku.** Karta znaleziska buduje linki z `refId`, `aliases`, `kev` i rejestru paczek, bez dodatkowego żądania. Pełne odnośniki są dopiero w `GET /findings/:id`. Propozycja: pole `links: Array<{label,url,type}>` (te same co w AdvisoryDetail, najwyżej 3) w każdym elemencie listy `/findings`. Usunie N dodatkowych żądań na stronie projektu.
8. **Historia paczki.** `GET /packages/:eco/:name` w mocku zwraca zakresy jako tekst (`"≥ 2.0.0, < 2.15.0"`), a panel parsuje go z powrotem na oś wersji. Propozycja: zwracać też surowe `ranges: OsvRange[]` z `AffectedRow`, panel sam zrobi tekst (`rangesText`).
9. **Parametry logiczne w zapytaniach.** Panel wysyła `true`, w adresie panelu trzyma `1`. Proszę, żeby serwer przyjmował oba (`1`, `true`), jak mock.
10. **`GET /fs/dirs`.** Panel zakłada `{ path, parent, dirs: [{ name, path, isRepo }] }`, a pusty `path` zwraca dyski i folder domowy. Proszę o wpis w API.md, bo okno „Dodaj projekt” stoi na tym kształcie.
11. **Powód akceptacji ryzyka.** Panel wymaga co najmniej 3 znaków i daty do 180 dni naprzód, tak jak `LIMITS.maxIgnoreDays`. Serwer powinien zwracać te same kody: `ignore.reason_required`, `ignore.until_invalid`, `ignore.until_too_far`.
12. **Błędy walidacji wytycznych.** Przy `400 guidelines.invalid` panel pokaże listę z `error.data.problems: Array<{ path, code }>`, jeśli serwer ją wyśle. Propozycja: dodać ją do API.md.

## Kody

13. **Słownik kodów błędów.** Panel tłumaczy kody przez `error.<kod>`; nieznany kod daje „Nieoczekiwany błąd (kod)”. Słownik obejmuje dziś kody z mocka i wszystkie `CzujkaError` znalezione w `src/**` (auth, request, security, validation, project, finding, ignore, guidelines, settings, advisory, ecosystem, check, feed, feeds, outbound, saved_query, client, token, fs, version, panel). Nowy kod po stronie serwera = nowy klucz w `src/ui/public/i18n/{pl,en}.js`, linter (`bun scripts/i18n-lint.ts`) pilnuje kompletu.
14. **Kody zdarzeń i powiadomień.** Panel ma zdania dla `event.*` i `notif.*` z listy w mocku oraz z `src/http`. Parametry powiadomień, których używa: `finding.new_p1 { advisory, package, version, project }`, `finding.overdue { advisory, package, project, days }`, `feed.failed { feed, error }`, `selfcheck.warn|failed { failed, warned }`, `risk.expiring { id, project, date }`.
15. **Uwagi `PackageCheck.notes`.** Panel rozbija `kod:argument` na pierwszym dwukropku (np. `name.lookalike:requests`) i tłumaczy `note.<kod>` z parametrem `{name}`.
16. **Powody priorytetu.** Panel zamienia `reasons[]` na klucze `reason.*` (znaki spoza `[a-z0-9]` na `_`, np. `epss>=0.5` na `reason.epss_0_5`). Nowy powód w `engine/priority.ts` wymaga klucza w słowniku, inaczej panel pokaże surowy kod.
