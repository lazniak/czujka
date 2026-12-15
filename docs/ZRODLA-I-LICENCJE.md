# Czujka: źródła danych i licencje

Stan: 2 grudnia 2026, wersja 0.0.1a. Dokument dla użytkownika i dla prawnika. Opiera się na badaniu `docs/research/zrodla-licencje.md` (i `.json`) oraz na kodzie `src/feeds/sources.ts`, `src/core/ecosystems.ts` i `src/feeds/outbound.ts`. Gdy badanie i kod się różnią, opisujemy to, co robi kod.

> **To analiza poglądowa, nie opinia prawna.** Autorzy nie są kancelarią. Wnioski o licencjach i prawie baz danych opierają się na tekstach publikowanych przez wydawców i na lekturze przepisów, a część potwierdzeń jest jeszcze do uzyskania na piśmie (sekcja 9). Przed użyciem w dużej organizacji albo przed publikacją lustra danych zapytaj prawnika.

## 1. Zasady

- Czujka pobiera **całe publiczne pliki** i dopasowuje je lokalnie. Nic o projektach użytkownika nie wychodzi z komputera.
- Każde źródło ma wpis z licencją, wymaganą notą, atrybucją i listą hostów, z którymi wolno się łączyć. Połączenie z innym hostem jest odrzucane przez kod.
- **Źródło bez jasnej licencji nie jest włączane domyślnie.** Debian i Ubuntu włącza wyłącznie użytkownik, po zobaczeniu noty.
- Panel ma ekran „Źródła i licencje”. Pokazuje noty wymagane przez licencje słowo w słowo, stan i wiek każdego źródła. Karta każdego wpisu w eksploratorze podaje też źródło rekordu i jego licencję.
- OSV nie ma jednej licencji dla całego zbioru. Rekordy nie niosą pola z licencją. Czujka ustala licencję po **prefiksie identyfikatora** (GHSA, PYSEC, MAL i tak dalej) i pokazuje ją przy rekordzie.
- Program (licencja MIT) i dane to osobne rzeczy. Dane trzymane są w osobnej bazie SQLite, a tabele publiczne da się skasować i odbudować.

## 2. Źródła z własnym kanałem pobierania

Tryb „domyślnie” znaczy włączone po instalacji. „Opcjonalnie” znaczy wyłączone, dopóki użytkownik ich nie włączy. Skan i sprawdzenie paczki niczego nie włączają i nie zmieniają listy pobieranych źródeł.

| Źródło | Wydawca | Co daje | Adres pobierania | Licencja | Atrybucja w panelu | Rytm |
|---|---|---|---|---|---|---|
| OSV.dev, zrzuty per ekosystem (domyślnie) | Google / OpenSSF | Podatności paczek (GHSA, PYSEC, RUSTSEC, GO i inne) oraz złośliwe paczki (MAL) | `https://osv-vulnerabilities.storage.googleapis.com/<EKOSYSTEM>/all.zip`, przyrost przez `<EKOSYSTEM>/modified_id.csv` (zakres bajtów) i pojedyncze `<ID>.json` | Per rekord, wg prefiksu: tabela w sekcji 3. [Opis OSV](https://google.github.io/osv.dev/data/) | `OSV.dev` oraz atrybucja rodziny | Co 3 godziny na ekosystem. Pełny zrzut co najmniej raz na 7 dni, w międzyczasie przyrost |
| CISA KEV (domyślnie) | CISA | Luki wykorzystywane w atakach | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt) | `Source: CISA KEV` | Co 6 godzin |
| FIRST EPSS (domyślnie) | FIRST.org (wyniki liczy Empirical Security) | Prawdopodobieństwo wykorzystania luki w 30 dni | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | Wolne w użyciu, atrybucja mile widziana, bez nazwanej licencji ([FAQ](https://www.first.org/epss/faq)) | `EPSS, FIRST.org` | Co 12 godzin |
| endoflife.date (domyślnie) | Współtwórcy endoflife.date | Daty końca wsparcia środowisk, systemów, baz, serwerów | `https://endoflife.date/api/v1/products/full` | [MIT](https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE) | `endoflife.date` | Co 24 godziny |
| MITRE CWE (domyślnie) | The MITRE Corporation | Nazwy klas błędów | `https://cwe.mitre.org/data/xml/cwec_latest.xml.zip` | [CWE Terms of Use](https://cwe.mitre.org/about/termsofuse.html) | `MITRE CWE` | Co 7 dni |
| ENISA EUVD (opcjonalnie) | ENISA | Mapowanie identyfikatorów EUVD na CVE | `https://euvdservices.enisa.europa.eu/api/dump/cve-euvd-mapping` | Bez jawnej licencji danych. [Nota prawna ENISA](https://www.enisa.europa.eu/about-enisa/legal-notice/legal-notice): powielanie dozwolone ze wskazaniem źródła | `EUVD, ENISA` | Co 24 godziny. Włącza tylko użytkownik |

Hosty dozwolone (każdy dla swojego źródła): `osv-vulnerabilities.storage.googleapis.com`, `www.cisa.gov`, `epss.empiricalsecurity.com`, `endoflife.date`, `cwe.mitre.org`, `euvdservices.enisa.europa.eu`, a dla źródeł opcjonalnych z sekcji niżej `nvd.nist.gov` (NVD) oraz `api.github.com`, `github.com`, `release-assets.githubusercontent.com`, `objects.githubusercontent.com` (lista CVE). Lista jest widoczna w panelu („Ruch i dziennik”).

### Opcjonalne na poziomie CVE: NVD i lista CVE (wyłączone domyślnie)

| Źródło | Wydawca | Licencja | Co i jak Czujka pobiera |
|---|---|---|---|
| NVD, pliki danych JSON 2.0 | NIST | [Domena publiczna (17 U.S.C.), proszona nota](https://nvd.nist.gov/developers/start-here) | Całe pliki `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<rok>.json.gz` (2002 do bieżącego, ok. 260 MB) i `nvdcve-2.0-modified.json.gz` z plikami `.meta` (SHA-256). Bez API, bez klucza, bez zapytań o pojedyncze CVE albo CPE. Co 6 godzin tylko `.meta` pliku `modified`; pliki roczne najwyżej co 7 dni i tylko zmienione; najwyżej jedno żądanie na 6 sekund. |
| Lista CVE V5 | CVE Program, MITRE | [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse) | Wydania `github.com/CVEProject/cvelistV5`: jedno zapytanie do API GitHuba o najnowsze wydanie (warunkowe), pełny stan z północy (ok. 700 MB) przy pierwszym przebiegu i raz w tygodniu, pomiędzy delta godzinowa (kilobajty do kilku MB). Skrót SHA-256 zasobu z GitHuba sprawdzany przed importem. |

Oba źródła włącza tylko człowiek (panel „Źródła” albo `czujka update nvd --enable`, `czujka update cvelist --enable`). Używane są tylko do uzupełnienia oceny CVSS, wagi i CWE we wpisach, które ich nie mają, oraz do listy CVE w sprawdzeniu technologii (zakresy CPE z NVD, zawsze „do sprawdzenia”). Nie tworzą znalezisk. Panel pokazuje przy danych CVE notę NVD („This product uses data from the NVD API but is not endorsed or certified by the NVD.”, z informacją o domenie publicznej) i notę MITRE z sekcji 4. Badanie oznaczyło oba źródła jako „używać domyślnie”; Czujka zostawia je wyłączone, bo dają ok. 1 GB pobrania przy pierwszym przebiegu, a dopasowanie paczek i tak opiera się na OSV.

### Ekosystemy OSV: co jest włączone

OSV pobieramy osobno dla każdego ekosystemu. Nigdy zbiorczym zrzutem. Ekosystemów jest 21, z czego 19 jest włączonych po instalacji (`defaultOn` w `src/core/ecosystems.ts`). Razem z KEV, EPSS, endoflife.date i CWE daje to 23 źródła włączone domyślnie.

| Grupa | Ekosystemy | Kiedy się włącza |
|---|---|---|
| Domyślnie po instalacji, 11 pierwszych | npm, PyPI, crates.io, Go, Maven, NuGet, Packagist, RubyGems, Hex, Pub, GitHub Actions | Od razu. Według badania razem około 310 MB, z czego npm około 223 MB |
| Domyślnie po instalacji, kolejne 8 | SwiftURL, Hackage, CRAN, Bitnami, Alpine, Rocky Linux, AlmaLinux, Red Hat | Od razu. Alpine ma licencję CC-BY-SA 4.0 (sekcja 7). Badanie nie podaje rozmiarów tej grupy, więc nie podajemy ich tutaj. Cała baza na komputerze deweloperskim z 2 grudnia 2026, przy 23 źródłach, zajmuje około 1,1 GB |
| Tylko użytkownik, po zobaczeniu noty | Debian (licencja niejawna), Ubuntu (CC-BY-SA 4.0, około 940 MB według badania), ENISA EUVD | Ręcznie w panelu. Kod ich nie włącza samoczynnie |

Rozmiary z badania pochodzą z 2 grudnia 2026 i rosną z czasem.

Kolumna „Tryb” w sekcji 3 powtarza pole `mode` z `src/feeds/sources.ts`. To opis licencyjny rodziny. O tym, co jest naprawdę włączone, decyduje `src/core/ecosystems.ts`, według tabeli powyżej. Różnica dotyczy rodzin Alpine, Red Hat, AlmaLinux, Rocky Linux i Bitnami: mają tryb „opcjonalnie”, a ich ekosystemy są włączone domyślnie. OSS-Fuzz i Android mają tryb „opcjonalnie” i nie mają kanału ekosystemowego.

## 3. Licencje wewnątrz OSV (po prefiksie identyfikatora)

Te rodziny nie mają własnych adresów. Ich dane przychodzą przez OSV. Rekord o prefiksie spoza listy dostaje wpis „Other OSV sources” z odesłaniem do dokumentacji OSV (bez jawnej licencji: patrz sekcja 9). Identyfikatory `CVE-` i `EUVD-` są przypisywane do źródeł CVE i EUVD.

| Rodzina | Prefiksy identyfikatorów | Wydawca | Licencja | Tryb |
|---|---|---|---|---|
| GitHub Advisory Database (GHSA) | GHSA | GitHub, Inc. | [CC-BY 4.0](https://github.com/github/advisory-database/blob/main/LICENSE.md) | domyślnie |
| PyPI Advisory Database (PYSEC) and PSF advisories | PYSEC, PSF | Python Packaging Authority / Python Software Foundation | [CC-BY 4.0](https://github.com/pypa/advisory-database/blob/main/LICENSE) | domyślnie |
| RustSec Advisory Database | RUSTSEC | Rust Secure Code Working Group | [CC0 1.0](https://github.com/rustsec/advisory-db/blob/main/LICENSE.txt) | domyślnie |
| Go Vulnerability Database | GO | The Go Authors | [CC-BY 4.0](https://github.com/golang/vulndb#license) | domyślnie |
| OpenSSF Malicious Packages | MAL | Open Source Security Foundation | [Apache-2.0](https://github.com/ossf/malicious-packages/blob/main/LICENSE) | domyślnie |
| OSS-Fuzz vulnerabilities | OSV | Google LLC / OSS-Fuzz | [CC-BY 4.0](https://github.com/google/oss-fuzz-vulns/blob/main/LICENSE) | opcjonalnie |
| Erlang Ecosystem Foundation CNA | EEF | Erlang Ecosystem Foundation | [CC-BY 4.0](https://cna.erlef.org/data-licensing/) | domyślnie |
| Haskell Security Advisories | HSEC | Haskell Security Response Team | [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/) | domyślnie |
| R Consortium Advisory Database | RSEC | R Consortium | [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) | domyślnie |
| opam security advisories | OSEC | OCaml community | [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/) | domyślnie |
| Julia Security Advisories | JLSEC | JuliaLang | [CC-BY 4.0](https://creativecommons.org/licenses/by/4.0/) | domyślnie |
| Drupal Advisory Database | DRUPAL | Drupal Security Team | [MIT](https://opensource.org/licenses/MIT) | domyślnie |
| curl security advisories | CURL | curl project | [MIT](https://curl.se/docs/copyright.html) | domyślnie |
| Android Security Bulletins | ASB, PUB | Google LLC / Android | [CC-BY 4.0](https://source.android.com/license) | opcjonalnie |
| Global Security Database (GSD) | GSD | Cloud Security Alliance | [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/) | domyślnie |
| Bitnami Vulnerability Database | BIT | Broadcom / Bitnami | [Apache-2.0](https://github.com/bitnami/vulndb/blob/main/LICENSE) | opcjonalnie |
| Debian Security Tracker (DSA, DLA, DTSA, DEBIAN-CVE) | DSA, DLA, DTSA, DEBIAN | Debian Security Team | [Not stated (unverified)](https://google.github.io/osv.dev/data/) | opcjonalnie |
| Ubuntu Security Notices (USN, UBUNTU-CVE, LSN) | UBUNTU, USN, LSN | Canonical Ltd. | [CC-BY-SA 4.0](https://github.com/canonical/ubuntu-security-notices/blob/main/LICENSE) | opcjonalnie |
| Alpine Linux secdb | ALPINE | Alpine Linux Development Team | [CC-BY-SA 4.0](https://secdb.alpinelinux.org/license.txt) | opcjonalnie |
| Red Hat Security Data | RHSA, RHBA, RHEA, RHLW | Red Hat, Inc. | [CC-BY 4.0](https://security.access.redhat.com/data) | opcjonalnie |
| AlmaLinux security advisories (ALSA) | ALSA, ALBA, ALEA | AlmaLinux OS Foundation | [MIT](https://github.com/AlmaLinux/osv-database) | opcjonalnie |
| Rocky Linux security advisories (RLSA) | RLSA, RXSA | Rocky Linux Project Authors | [BSD-3-Clause](https://rockylinux.org/licensing) | opcjonalnie |
| Other OSV sources | pozostałe | OSV.dev | [See OSV data sources](https://google.github.io/osv.dev/data/) | domyślnie |

## 4. Noty wymagane przez licencje, dosłownie

Teksty w oryginale (po angielsku), tak jak Czujka pokazuje je w panelu. Zdanie „Changes: records were converted and indexed locally by Czujka.” spełnia wymóg oznaczenia zmian z licencji CC-BY i Apache-2.0. Dla rodzin CC0 nota nie jest wymagana, panel pokazuje samą atrybucję.

**osv: OSV.dev: per-ecosystem dumps**

```text
Vulnerability data: OSV.dev (https://osv.dev) and its upstream databases; the licence of each record follows its source, listed below. Changes: records were converted and indexed locally by Czujka.
```

Atrybucja w panelu: `OSV.dev`.

**kev: CISA Known Exploited Vulnerabilities Catalog**

```text
The KEV database is distributed under the Creative Commons 0 1.0 License. Information provided at any 3rd party links included in the KEV database is bound by the policies and licenses of those 3rd party websites. Use of the information does not authorize use of the CISA Logo or DHS Seal, nor should such use be interpreted as an endorsement by CISA or DHS.
```

Atrybucja w panelu: `Source: CISA KEV`.

**epss: Exploit Prediction Scoring System (EPSS)**

```text
EPSS, FIRST.org, https://www.first.org/epss/
```

Atrybucja w panelu: `EPSS, FIRST.org`.

**eol: endoflife.date**

```text
Copyright 2020 endoflife.date contributors. Licensed under the MIT License.
```

Atrybucja w panelu: `endoflife.date`.

**cwe: Common Weakness Enumeration (CWE)**

```text
Copyright © The MITRE Corporation. CWE is free to use by any organization or individual for any research, development, and/or commercial purposes, per the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html). CWE is a trademark of The MITRE Corporation.
```

Atrybucja w panelu: `MITRE CWE`.

**euvd: European Union Vulnerability Database (EUVD): EUVD to CVE mapping**

```text
Source: European Union Vulnerability Database (EUVD), ENISA, https://euvd.enisa.europa.eu/
```

Atrybucja w panelu: `EUVD, ENISA`.

**nvd: National Vulnerability Database (NVD)**

```text
This product uses data from the NVD API but is not endorsed or certified by the NVD.
```

Atrybucja w panelu: `NVD`.

**cve: CVE List**

```text
CVE® is a registered trademark of The MITRE Corporation. Copyright © The MITRE Corporation. Use of CVE data is subject to the CVE Terms of Use: https://www.cve.org/Legal/TermsOfUse
```

Atrybucja w panelu: `CVE Program`.

**osv-ghsa: GitHub Advisory Database (GHSA)**

```text
Contains data from the GitHub Advisory Database (CC BY 4.0, https://github.com/github/advisory-database). Changes: records were converted and indexed locally by Czujka.
```

Atrybucja w panelu: `GitHub Advisory Database (GHSA)`.

**osv-pypa: PyPI Advisory Database (PYSEC) and PSF advisories**

```text
Contains data from the PyPA Advisory Database and the Python Software Foundation (CC BY 4.0). Changes: records were converted and indexed locally by Czujka.
```

Atrybucja w panelu: `PyPI Advisory Database (PYSEC) and PSF advisories`.

**osv-rustsec: RustSec Advisory Database**

Licencja nie wymaga noty. Czujka pokazuje samą atrybucję: RustSec Advisory Database.

Atrybucja w panelu: `RustSec Advisory Database`.

**osv-go: Go Vulnerability Database**

```text
Contains data from the Go Vulnerability Database by The Go Authors (CC BY 4.0). Changes: records were converted and indexed locally by Czujka.
```

Atrybucja w panelu: `Go Vulnerability Database`.

**osv-mal: OpenSSF Malicious Packages**

```text
Contains data from OpenSSF Malicious Packages, licensed under the Apache License 2.0. Changes: records were converted and indexed locally by Czujka.
```

Atrybucja w panelu: `OpenSSF Malicious Packages`.

**osv-ossfuzz: OSS-Fuzz vulnerabilities**

```text
Contains data from OSS-Fuzz by Google LLC (CC BY 4.0). Changes: records were converted and indexed locally by Czujka.
```

Atrybucja w panelu: `OSS-Fuzz vulnerabilities`.

**osv-eef: Erlang Ecosystem Foundation CNA**

```text
Contains data from the Erlang Ecosystem Foundation CNA (CC BY 4.0). Changes: records were converted and indexed locally by Czujka.
```

Atrybucja w panelu: `Erlang Ecosystem Foundation CNA`.

**osv-haskell: Haskell Security Advisories**

Licencja nie wymaga noty. Czujka pokazuje samą atrybucję: Haskell Security Advisories.

Atrybucja w panelu: `Haskell Security Advisories`.

**osv-rconsortium: R Consortium Advisory Database**

```text
Contains data from the R Consortium Advisory Database, licensed under the Apache License 2.0. Changes: records were converted and indexed locally by Czujka.
```

Atrybucja w panelu: `R Consortium Advisory Database`.

**osv-opam: opam security advisories**

Licencja nie wymaga noty. Czujka pokazuje samą atrybucję: opam security advisories.

Atrybucja w panelu: `opam security advisories`.

**osv-julia: Julia Security Advisories**

```text
Contains data from Julia Security Advisories (CC BY 4.0). Changes: records were converted and indexed locally by Czujka.
```

Atrybucja w panelu: `Julia Security Advisories`.

**osv-drupal: Drupal Advisory Database**

```text
Contains data from the Drupal Advisory Database, licensed under the MIT License.
```

Atrybucja w panelu: `Drupal Advisory Database`.

**osv-curl: curl security advisories**

```text
Contains data from curl security advisories, licensed under the MIT License.
```

Atrybucja w panelu: `curl security advisories`.

**osv-android: Android Security Bulletins**

```text
Contains data from Android Security Bulletins (CC BY 4.0). Changes: records were converted and indexed locally by Czujka.
```

Atrybucja w panelu: `Android Security Bulletins`.

**osv-gsd: Global Security Database (GSD)**

Licencja nie wymaga noty. Czujka pokazuje samą atrybucję: Global Security Database (GSD).

Atrybucja w panelu: `Global Security Database (GSD)`.

**osv-bitnami: Bitnami Vulnerability Database**

```text
Contains data from the Bitnami Vulnerability Database, licensed under the Apache License 2.0. Changes: records were converted and indexed locally by Czujka.
```

Atrybucja w panelu: `Bitnami Vulnerability Database`.

**osv-debian: Debian Security Tracker (DSA, DLA, DTSA, DEBIAN-CVE)**

```text
Data from the Debian Security Tracker. No data licence is stated by the publisher: for local use only, do not redistribute.
```

Atrybucja w panelu: `Debian Security Tracker (DSA, DLA, DTSA, DEBIAN-CVE)`.

**osv-ubuntu: Ubuntu Security Notices (USN, UBUNTU-CVE, LSN)**

```text
Contains data from Ubuntu Security Notices by Canonical Ltd. (CC BY-SA 4.0, https://creativecommons.org/licenses/by-sa/4.0/). Changes: records were converted and indexed locally by Czujka. A database redistributed with these records is shared under CC BY-SA 4.0.
```

Atrybucja w panelu: `Ubuntu Security Notices (USN, UBUNTU-CVE, LSN)`.

**osv-alpine: Alpine Linux secdb**

```text
Contains data from Alpine Linux secdb (CC BY-SA 4.0, https://creativecommons.org/licenses/by-sa/4.0/). Changes: records were converted and indexed locally by Czujka. A database redistributed with these records is shared under CC BY-SA 4.0.
```

Atrybucja w panelu: `Alpine Linux secdb`.

**osv-redhat: Red Hat Security Data**

```text
Contains data from Red Hat Security Data (CC BY 4.0), original at https://security.access.redhat.com/data. Changes: records were converted and indexed locally by Czujka.
```

Atrybucja w panelu: `Red Hat Security Data`.

**osv-almalinux: AlmaLinux security advisories (ALSA)**

```text
Contains data from AlmaLinux security advisories, licensed under the MIT License.
```

Atrybucja w panelu: `AlmaLinux security advisories (ALSA)`.

**osv-rocky: Rocky Linux security advisories (RLSA)**

```text
Copyright 2021 Rocky Linux Project Authors. Contains data licensed under the 3-Clause BSD License.
```

Atrybucja w panelu: `Rocky Linux security advisories (RLSA)`.

**osv-other: Other OSV sources**

Licencja nie wymaga noty. Czujka pokazuje samą atrybucję: Other OSV sources.

Atrybucja w panelu: `Other OSV sources`.

## 5. Rytm i grzeczność wobec serwerów

Czujka ma być dobrym gościem. Jedno miejsce w kodzie (`src/feeds/outbound.ts`) otwiera połączenia, i zawsze według tych reguł:

- **Tylko HTTPS**, tylko port 443, bez haseł w adresie.
- **Tylko GET i HEAD**, bez ciała i bez ciasteczek (`credentials: omit`). Dozwolone nagłówki żądania: `If-None-Match`, `If-Modified-Since`, `Accept` i `Range`. Każdy inny jest odrzucany.
- **Żądania warunkowe.** Czujka wysyła `If-None-Match` albo `If-Modified-Since`. Odpowiedź 304 kończy sprawę bez pobierania. Tam, gdzie źródło tego nie obsługuje (EUVD), pobiera plik całkowicie, nie częściej niż raz na dobę. Badanie sprawdziło `curl`-em, że OSV, EPSS i endoflife.date odpowiadają 304, a KEV i CWE tylko na `If-Modified-Since`.
- **Własny `User-Agent`** o stałej treści, bez danych o użytkowniku, komputerze czy projekcie: `Czujka/0.0.1a (+https://github.com/lazniak/czujka; local vulnerability feed mirror)`.
- **Hosty z listy źródła.** Przekierowanie (do 3) jest śledzone ręcznie i sprawdzane przeciw tej samej liście. Przekierowanie na obcy host jest odrzucane.
- **Jedno źródło naraz.** Harmonogram budzi się co minutę i bierze źródła, którym minął termin. Nie ma równoległego zalewania serwera.
- **Przyrost zamiast pełnego zrzutu.** Dla OSV Czujka czyta początek `modified_id.csv` żądaniem z zakresem bajtów i pobiera pojedyncze rekordy, gdy zmieniło się ich niewiele (do 200). Pełny zrzut ekosystemu bierze co najmniej raz na 7 dni, żeby zauważyć rekordy usunięte.
- **Wycofanie po błędzie.** Po awarii ponowienie po 5 minutach, po 30 minutach, po 2 godzinach, potem zwykły rytm.
- **Limity.** Czas jednego połączenia 120 sekund, najwyżej 1,5 GB na pobranie, limit bajtów liczony na strumieniu.
- **Dziennik.** Każde żądanie (host, ścieżka, status, bajty, czas) trafia do dziennika widocznego w panelu. Odmowy też.

Serwer źródła widzi adres IP użytkownika i stały `User-Agent`. Niczego więcej.

Ustawienie „Aktualizuj dane samodzielnie” (`feeds.autoUpdate`) wyłączone oznacza pełną pracę bez sieci. Wtedy dane odświeża tylko przycisk „Pobierz teraz”.

## 6. Źródła świadomie nieużywane

Badanie sprawdzało też źródła, których Czujka nie używa. Powody:

| Źródło | Powód |
|---|---|
| **Chainguard i Wolfi** (ekosystemy w OSV) | Licencja CC-BY-NC-ND 4.0 oraz osobna licencja dla komercyjnych skanerów. Zakaz użycia komercyjnego i zakaz zmian: zaindeksowanie do SQLite i wzbogacenie to adaptacja. Organizacje mogą używać Czujki komercyjnie, a dane trafiłyby do ewentualnego lustra. Ryzyko za duże. |
| **SUSE, openSUSE, Mageia, openEuler, TuxCare, Echo, Root, MinimOS** (ekosystemy w OSV) | Dokumentacja OSV z 2 grudnia 2026 nie podaje licencji. Czujka nie pobiera ich wcale. Warunek włączenia: licencja potwierdzona u dostawcy i dopisana do białej listy. |
| **Zbiorczy zrzut OSV** (`all.zip` w korzeniu, około 3,2 GB) | Zawiera ekosystemy Chainguard i Wolfi, więc zawiera dane na licencji NC-ND. Czujka bierze wyłącznie zrzuty pojedynczych ekosystemów. |
| **API EPSS** (`api.first.org`) | Dokumentacja wprost zabrania używania go do kopii hurtowej. Zapytania o konkretne CVE ujawniałyby, czego użytkownik używa. Czujka bierze dzienny plik CSV. |
| **API NVD 2.0** i **klucz NVD** | Limit 5 zapytań na 30 sekund bez klucza. Klucza nie wolno współdzielić z innymi, więc nie da się go wbudować w otwarty program. Zapytania o pojedyncze CVE albo CPE ujawniałyby pakiety użytkownika. Czujka nie używa klucza NVD i nie prosi o niego. |
| **Repozytorium GitHub Advisory Database** (klon, około 3,6 GB) i API GitHub (60 zapytań na godzinę) | Wpisy GHSA są już w OSV, mniejsze i świeższe. Klonowanie jest nieekonomiczne. |
| **Pełne API EUVD** | Pełny skan to około 4300 zapytań po 100 rekordów, bez żądań warunkowych. Ciężkie bez zgody ENISA. Czujka bierze tylko dump mapowania. |
| **Debian Security Tracker** (własny JSON) | Licencja niejawna. Dane Debiana są dostępne tylko przez OSV, jako opcja użytkownika, bez redystrybucji. |
| **deps.dev** | Odpowiedź o konkretnej paczce wymaga zapytania sieciowego o tę paczkę, co łamie zasadę „żadne zapytanie o paczkę nie opuszcza komputera”. Hurtowo tylko przez BigQuery. |
| **OpenSSF Scorecard** | Brak hurtowego zrzutu. Wyniki tylko per repozytorium, a to ujawnia nazwy repozytoriów. |
| **moje.cert.pl** | Nie znaleziono publicznej dokumentacji ani licencji. |
| **Microsoft MSRC, Shadowserver, Docker Scout** | Warunki nie zostały zbadane albo nie dało się ich potwierdzić. |

Lista ostrzeżeń CERT Polska (`hole.cert.pl`) ma jasną politykę użycia (dowolny cel, także komercyjny), ale dotyczy domen phishingowych, nie podatności paczek. Czujka jej nie używa.

## 7. Prawo sui generis do baz danych i lustro rządowe

**Prawo sui generis.** Dyrektywa 96/9/WE i polska ustawa z 27 lipca 2001 r. o ochronie baz danych dają producentowi bazy, który poniósł istotny nakład, wyłączne prawo do pobierania danych i wtórnego ich wykorzystania w całości lub w istotnej części. Ochrona trwa 15 lat, ale istotna zmiana zawartości liczy się od nowa, więc stale aktualizowane bazy są chronione w praktyce bez końca. Prawo przysługuje m.in. producentowi będącemu obywatelem albo osobą prawną z siedzibą w UE. Ustawa wyłącza z dozwolonego użytku „powtarzające się i systematyczne pobieranie” sprzeczne z normalnym korzystaniem (art. 8 ust. 2).

**Co z tego wynika dla Czujki.**

1. Pobranie **całej** bazy na dysk i dopasowywanie lokalnie to „pobranie w całości”. Jest legalne za zgodą producenta (licencja, warunki) albo na podstawie wyjątku. Wyjątki (badawczy niekomercyjny, bezpieczeństwo wewnętrzne) są wąskie i nie pokrywają programu udostępnianego publicznie. Dlatego wybieramy źródła z **jawną licencją**: CC0, CC-BY, Apache, MIT, BSD, domena publiczna.
2. Licencje Creative Commons 4.0 obejmują wprost prawa sui generis. CC0 się ich zrzeka. Źródła na tych licencjach mają więc pokryte także prawo bazodanowe.
3. Większość źródeł jest amerykańska (NIST, CISA, MITRE, GitHub, Google, Red Hat). Prawo sui generis przysługuje producentowi z UE, więc tam ryzyko poza licencją jest mniejsze. Nie opieramy na tym zgodności: są jeszcze prawa autorskie do opisów i regulaminy.
4. Źródła **europejskie** to ENISA (EUVD) oraz NASK i CERT Polska (te dwa ostatnie Czujka nie używa). Tam sui generis może realnie działać, więc potrzebna jest wyraźna zgoda. ENISA daje ogólną zgodę na powielanie materiałów strony ze wskazaniem źródła, ale dla API i danych EUVD brak jawnej licencji. Dlatego EUVD jest opcjonalne, a w kodzie pobieramy tylko dump mapowania.
5. Zachowania grzeczne (sekcja 5) ograniczają ryzyko zarzutu „powtarzającego się, systematycznego pobierania”: rzadkie, warunkowe żądania, jedno połączenie naraz, pełne zrzuty tylko przy zmianie.

**Czujka jako lokalne narzędzie a lustro rządowe.** Użycie lokalne nie wyzwala wymogów udostępniania dalej. Lustro, czyli udostępnienie zebranych danych innym, tak. Jeśli rząd zechce prowadzić lustro albo centralną kopię:

- **Share-alike.** Ubuntu i Alpine są na CC-BY-SA 4.0. Baza zawierająca te dane, udostępniana dalej, byłaby materiałem zaadaptowanym i musiałaby być udostępniona na CC-BY-SA 4.0. W kodzie nota rodziny mówi to wprost. Zalecenie z badania: trzymać dane Ubuntu i Alpine osobno (osobny plik albo tabela z oznaczeniem licencji), żeby share-alike nie objął reszty. Najprostsze: lustro bez nich.
- **Wykluczenia.** Bez Chainguard i Wolfi (NC-ND). Bez źródeł o niejasnej licencji (Debian, SUSE i pozostałe z sekcji 6) do czasu pisemnego potwierdzenia.
- **Atrybucja per źródło.** Lustro musi zachować noty z sekcji 4, w tym znak MITRE dla CVE i CWE oraz zakaz sugerowania poparcia przez CISA, DHS i NVD.
- **Biała lista.** Zalecenie z badania: w kodzie lustra biała lista prefiksów identyfikatorów na licencje i test, że lustro nie zawiera żadnego identyfikatora spoza listy.
- **Źródła europejskie.** ENISA i podobne: pisemna zgoda przed lustrem.
- **EPSS.** Brak jawnego zakazu redystrybucji, ale zalecane potwierdzenie z FIRST.
- **Program.** Czujka (licencja MIT) nie jest adaptacją danych, jeśli dane trzymane są osobno. To wniosek z tekstu licencji, nie opinia prawna.

## 8. Czego ten dokument nie rozstrzyga

Nie rozstrzyga, czy konkretne użycie przez konkretną organizację jest zgodne z prawem. Nie zastępuje umów ani pisemnych zgód wydawców. Część cytowanych przepisów czytano z tekstu pierwotnego ustawy. Tekst jednolity (Dz.U. 2024 poz. 1769, wskazanie wtórne) wymaga porównania. Tekst dyrektywy 96/9/WE nie był czytany bezpośrednio.

## 9. Do potwierdzenia pisemnie u wydawców

- **Google (OSV).** Jedna licencja agregatu i status rekordów wzbogacanych przez OSV (purl, zakresy wersji, relacje). Dziś licencję ustala się po prefiksie.
- **Rekordy OSV o nieznanym prefiksie.** Kod przypisuje je do wpisu „Other OSV sources” bez jawnej licencji. Do rozstrzygnięcia przed jakąkolwiek redystrybucją.
- **Debian Security Team** (`security@debian.org`, `team@security.debian.org`). Licencja danych Debian Security Tracker i rekordów DSA, DLA, DTSA.
- **ENISA** (`info@enisa.europa.eu`). Licencja danych i API EUVD oraz zgoda na lustro.
- **FIRST.** Forma atrybucji EPSS i zgoda na redystrybucję.
- **MITRE.** Dokładny tekst „copyright designation” z nagłówka cve.org dla not CVE. Badanie oznaczyło go jako niezweryfikowany.
- **Dostawcy SUSE, openSUSE, Mageia, openEuler, TuxCare, Echo, Root, MinimOS.** Licencje, gdyby kiedyś miały wejść na białą listę.
- **CAPEC.** Dokładne warunki użycia (nie zbadano).
- **Zasoby wydań GitHub** (np. lista CVE V5): działanie żądań warunkowych (nie sprawdzono).
- **Prawnik.** Porównanie ustawy o ochronie baz danych z tekstem jednolitym oraz lektura dyrektywy 96/9/WE. Ocena, czy zachowanie Czujki mieści się w art. 8 ust. 2.
- [do uzupełnienia: data i odpowiedzi wydawców, gdy nadejdą]

## 10. Skąd to wiadomo

Pełne wpisy per źródło (adresy, rozmiary, cytaty z licencji, wyniki sprawdzeń żądań warunkowych, uwagi): `docs/research/zrodla-licencje.md` i `docs/research/zrodla-licencje.json`. Kod: `src/feeds/sources.ts` (źródła, noty, hosty, mapowanie prefiksów), `src/core/ecosystems.ts` (które ekosystemy i kiedy się włączają), `src/feeds/outbound.ts` (reguły połączeń). W panelu: „Źródła i licencje” i „Ruch i dziennik”.
