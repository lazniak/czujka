# Czujka: źródła danych o podatnościach, licencje i warunki użycia

Stan na **2026-12-02**. Research prawno-techniczny (poglądowy, nie jest opinią prawną). Adresy sprawdzono realnie (`curl -sI`, małe pliki pobrano i obejrzano; nic większego niż 30 MB nie pobierano, duże tylko HEAD). Strony warunków czytano u źródła.

Oznaczenia pewności w tekście: **PEWNE** = przeczytane u źródła albo sprawdzone curl; **WTÓRNE** = z wyszukiwarki, repozytorium trzeciego lub streszczenia narzędzia; **NIEZWERYFIKOWANE** = nie udało się potwierdzić. Plik maszynowy: `zrodla-licencje.json` (te same wpisy).

## Wnioski w pigułce

1. **Rdzeń domyślny (licencje jawne, bezproblemowe):** OSV.dev zrzuty ekosystemów pakietów (GHSA CC-BY 4.0, PyPA/PSF CC-BY 4.0, RustSec CC0, Go CC-BY 4.0, OpenSSF malicious-packages Apache-2.0, EEF, Julia, Haskell, opam, Drupal), CISA KEV (CC0), FIRST EPSS (darmowe, atrybucja prośbą), NVD (domena publiczna, nota), CVE List V5 (CVE ToU: zachować copyright MITRE i licencję), CISA Vulnrichment (CC0, siedzi w CVE), endoflife.date (MIT), MITRE CWE (licencja MITRE).
2. **Pułapka nr 1: Chainguard i Wolfi w OSV mają licencję CC-BY-NC-ND 4.0** (+ osobna licencja dla komercyjnych skanerów). `all.zip` z głównego katalogu (3,2 GB) zawiera te ekosystemy. Nie pobierać zrzutu głównego, tylko wybrane ekosystemy.
3. **Pułapka nr 2: CC-BY-SA 4.0 (Ubuntu, Alpine)** – share-alike obejmuje bazę (prawo sui generis) zawierającą te dane, gdy jest udostępniana dalej. Lokalne użycie nie wyzwala SA; rządowe lustro tak. Trzymać osobno, opcjonalnie.
4. **Pułapka nr 3: Debian** – OSV nie podaje licencji dla danych Debiana (a Debian Security Tracker jest tylko „publicznie dostępny”). Licencja niewyjaśniona: tylko opcjonalnie, bez redystrybucji, najlepiej z pisemnym potwierdzeniem.
5. **Pułapka nr 4: OSV nie ma jednej licencji agregatu**, rekordy nie niosą pola licencji; licencję ustala się po prefiksie ID (GHSA, PYSEC, MAL…). Program musi mapować prefiks → licencja i generować ekran „Źródła”. Dodatkowo kilka ekosystemów (SUSE, openSUSE, Mageia, openEuler, TuxCare, Echo, Root, MinimOS) nie ma w dokumentacji OSV żadnej licencji.
6. **Pułapka nr 5: EPSS API nie służy do kopii hurtowej** (dokumentacja wprost); używać dziennego CSV. **NVD API**: 5 zapytań/30 s bez klucza, 50 z kluczem; klucza nie wolno współdzielić (nie wbudowywać w otwarty program); używać feedów JSON 2.0.
7. **EUVD (ENISA)**: brak jawnej licencji danych (jest ogólna zgoda ENISA na powielanie ze wskazaniem źródła), brak ETag, pełny skan to ok. 4 300 zapytań; dump mapowania EUVD↔CVE (12,7 MB) i dump KEV są dostępne i wystarczą. ENISA i NASK/CERT Polska to producenci z UE, więc tylko tu prawo sui generis mogłoby realnie działać (poza licencją).

## Tabela zbiorcza

| id | źródło | licencja | atrybucja / nota | rozmiar (przybl.) | aktualizacje | warunkowe GET | werdykt |
|---|---|---|---|---|---|---|---|
| osv-dev | OSV.dev: zrzuty hurtowe per ekosystem | Per zrodlo danych (CC0 / CC-BY 4.0 / CC-BY-SA 4.0 / Apache-2.0 / MIT / BSD / CC… | Wymagana tam, gdzie licencja zrodla to CC-BY/CC-BY-SA/Apache: wskazac tworce (np. 'GitHub… | 313.0 MB | ciagle (obiekty w buckecie modyfikowane co kilkan… | TAK | **UŻYWAĆ DOMYŚLNIE** |
| osv-ghsa | OSV: GitHub Advisory Database (GHSA-*) | CC-BY 4.0 | CC-BY 4.0: zachowac wskazanie tworcy (GitHub, Inc. / GitHub Advisory Database), URL licen… | n/d | ciagle (jak osv-dev) | TAK | **UŻYWAĆ DOMYŚLNIE** |
| osv-pypa-psf | OSV: PyPA Advisory DB (PYSEC-*) i PSF (PSF-*) | CC-BY 4.0 | CC-BY 4.0: wskazac Python Packaging Authority / PSF, licencje, zmiany. | 38.4 MB | ciagle (jak osv-dev) | TAK | **UŻYWAĆ DOMYŚLNIE** |
| osv-rustsec | OSV: RustSec Advisory DB (RUSTSEC-*) | CC0 1.0 | Nie wymagana (CC0); grzecznosciowo wspomniec. | 4.0 MB | ciagle (jak osv-dev) | TAK | **UŻYWAĆ DOMYŚLNIE** |
| osv-go-vulndb | OSV: Go Vulnerability Database (GO-*) | CC-BY 4.0 | CC-BY 4.0: 'The Go Authors / Go Vulnerability Database'; licencja; zmiany. | 13.1 MB | ciagle (jak osv-dev) | TAK | **UŻYWAĆ DOMYŚLNIE** |
| osv-malicious-packages | OSV: OpenSSF malicious-packages (MAL-*) | Apache-2.0 | Apache-2.0: zachowac informacje o licencji i znaki praw autorskich (NOTICE), oznaczyc zmi… | n/d | ciagle (jak osv-dev) | TAK | **UŻYWAĆ DOMYŚLNIE** |
| osv-oss-fuzz | OSV: OSS-Fuzz (OSV-*) | CC-BY 4.0 | CC-BY 4.0 (Google LLC / OSS-Fuzz). | 3.2 MB | ciagle (jak osv-dev) | TAK | **UŻYWAĆ OPCJONALNIE** |
| osv-lang-others | OSV: pozostale zrodla jezykowe (EEF, Drupal, GSD, Hackage, R Consorti… | Mieszane: CC-BY 4.0 (EEF, Julia, Android), CC0 (GSD, Haskell, opam), MIT (Drupa… | Atrybucja per zrodlo zgodnie z licencja (CC-BY: tworca+licencja+zmiany; MIT/Apache: noty). | 25.5 MB | ciagle (jak osv-dev) | TAK | **UŻYWAĆ DOMYŚLNIE** |
| osv-debian | OSV: Debian (DSA, DLA, DTSA, DEBIAN-CVE) | NIEZWERYFIKOWANE: brak jawnej licencji danych Debian Security Tracker na stroni… | Brak wymogu znanego; grzecznosciowo 'Debian Security Tracker'. | 88.3 MB | ciagle (jak osv-dev) | TAK | **UŻYWAĆ OPCJONALNIE** |
| osv-ubuntu | OSV: Ubuntu (UBUNTU-CVE, USN, LSN) | CC-BY-SA 4.0 | CC-BY-SA 4.0: Canonical Ltd., licencja, link, zmiany; udostepniana dalej baza z tymi dany… | 938.6 MB | ciagle (jak osv-dev) | TAK | **UŻYWAĆ OPCJONALNIE** |
| osv-alpine | OSV: Alpine (ALPINE-CVE-*; konwersja SecDB) | CC-BY-SA 4.0 | CC-BY-SA 4.0 (Alpine Linux Development Team / secdb). | 9.4 MB | ciagle (jak osv-dev) | TAK | **UŻYWAĆ OPCJONALNIE** |
| osv-redhat | OSV: Red Hat Security Data (RHSA/RHBA/RHEA) + CSAF/VEX | CC-BY 4.0 | Wymagana: atrybucja 'Red Hat' + link do oryginalu przy dystrybucji danych lub ich zmodyfi… | 31.1 MB | ciagle (jak osv-dev) | TAK | **UŻYWAĆ OPCJONALNIE** |
| osv-almalinux-rocky | OSV: AlmaLinux (ALSA) i Rocky Linux (RLSA) | MIT (AlmaLinux), BSD 3-Clause (Rocky Linux) | MIT/BSD: zachowac copyright i tekst licencji. | 13.9 MB | ciagle (jak osv-dev) | TAK | **UŻYWAĆ OPCJONALNIE** |
| osv-vendor-permissive | OSV: obrazy/dystrybucje z licencja permisywna (Azure Linux, BellSoft/… | MIT (Azure Linux, BellSoft) / Apache-2.0 (CleanStart, Docker Hardened Images, B… | Zachowac noty MIT/Apache. | 74.1 MB | ciagle (jak osv-dev) | TAK | **UŻYWAĆ OPCJONALNIE** |
| osv-chainguard-wolfi | OSV: Chainguard i Wolfi (CGA-*) | CC-BY-NC-ND 4.0 + Chainguard License for Commercial Scanners | N/D (nie uzywac). | 1580.4 MB | ciagle (jak osv-dev) | TAK | **NIE UŻYWAĆ** |
| osv-git-linux | OSV: ekosystemy GIT (227 MB) i Linux (62 MB) | NIEZWERYFIKOWANE jako zrodlo OSV; tresc pochodzi z rekordow CVE (kernel.org CNA… | Wg CVE ToU: zachowac copyright MITRE i licencje. | 290.1 MB | ciagle (jak osv-dev) | TAK | **UŻYWAĆ OPCJONALNIE** |
| osv-unlisted-distros | OSV: dystrybucje bez licencji w docs (SUSE, openSUSE, Mageia, openEul… | NIEZWERYFIKOWANE: ich licencji nie ma na stronie data.md OSV (wersja z 2026-12-… | N/D | 235.6 MB | ciagle (jak osv-dev) | TAK | **NIE UŻYWAĆ** |
| cisa-kev | CISA Known Exploited Vulnerabilities (KEV) | Creative Commons CC0 1.0 Universal | Niewymagana (CC0). Zalecane grzecznosciowo: 'Zrodlo: CISA KEV'. | 1.9 MB | na biezaco przy dodaniu wpisu (kilka razy w tygod… | CZĘŚCIOWO | **UŻYWAĆ DOMYŚLNIE** |
| first-epss | FIRST EPSS (Exploit Prediction Scoring System) | Wolne i otwarte; brak nazwanej licencji (atrybucja prosba) | Zalecana ('requested'): wskazac EPSS/FIRST (np. 'EPSS, FIRST.org, https://www.first.org/e… | 2.9 MB | codziennie (ok. 12:00-13:30 UTC; plik z 2026-12-0… | TAK | **UŻYWAĆ DOMYŚLNIE** |
| enisa-euvd | ENISA European Union Vulnerability Database (EUVD) | Brak jawnej licencji danych EUVD; ogolna zgoda ENISA na powielanie materialow s… | Wskazac zrodlo: 'European Union Vulnerability Database (EUVD), ENISA, euvd.enisa.europa.e… | 12.9 MB | API na biezaco; dumpy codziennie o 07:00 UTC (wg … | NIE | **UŻYWAĆ OPCJONALNIE** |
| nvd-feeds | NVD (NIST): JSON data feeds 2.0 | Domena publiczna (publikacje NIST, 17 U.S.C.) + proszona nota | Proszona prominentna nota (ponizej) i prawo uzycia nazwy NVD wylacznie do wskazania zrodl… | 253.5 MB | modified/recent co ok. 2 h (Last-Modified modifie… | TAK | **UŻYWAĆ DOMYŚLNIE** |
| nvd-api | NVD API 2.0 | NVD API Terms of Use / domena publiczna | Jak nvd-feeds. | n/d | na biezaco | NIE | **UŻYWAĆ OPCJONALNIE** |
| nvd-cpe | NVD: CPE Dictionary i CPE Match feed | Domena publiczna + nota NVD | Jak nvd-feeds. | 1006.8 MB | dziennie (Last-Modified 2026-12-01 05:00:12 GMT) | TAK | **UŻYWAĆ OPCJONALNIE** |
| cvelist-v5 | CVE List V5 (CVEProject/cvelistV5) | CVE Program Terms of Use (licencja MITRE, perpetual/royalty-free/irrevocable; S… | Zachowac 'MITRE's copyright designation' i tekst licencji (wymog warunkowy licencji). Zal… | 680.9 MB | release godzinny (tag cve_2026-12-02_0200Z opubli… | ? | **UŻYWAĆ DOMYŚLNIE** |
| cisa-vulnrichment | CISA Vulnrichment (SSVC, CWE, CVSS w kontenerze ADP) | Repozytorium: CC0 1.0; w rekordach CVE: CVE Terms of Use | CC0 w repo: niewymagana; w rekordach CVE obowiazuje nota MITRE (patrz cvelist-v5). Zaleca… | n/d | razem z cvelistV5 (wyniki wracaja do korpusu CVE … | ? | **UŻYWAĆ DOMYŚLNIE** |
| endoflife-date | endoflife.date API v1 | MIT License | MIT: zachowac nota praw autorskich 'Copyright 2020 endoflife.date contributors' i tekst l… | 3.1 MB | wiele razy dziennie (generated_at 2026-12-02T03:1… | TAK | **UŻYWAĆ DOMYŚLNIE** |
| github-advisory-database | GitHub Advisory Database (repo github/advisory-database) | CC-BY 4.0 | CC-BY 4.0 (jak osv-ghsa). | 3697.5 MB | kilka razy dziennie (pushed_at 2026-12-02 01:49) | ? | **NIE UŻYWAĆ** |
| cert-pl-hole | CERT Polska: Lista Ostrzezen przed niebezpiecznymi stronami (hole.cer… | Polityka wykorzystania danych CERT Polska (dowolny cel, takze komercyjny) | Niewymagana; jesli podajemy, bez sugerowania wspolpracy/poparcia. | 2.7 MB | na biezaco (pliki odswiezane co kilka minut; Last… | TAK | **UŻYWAĆ OPCJONALNIE** |
| cert-pl-moje | CERT Polska: moje.cert.pl (API/dane) | NIEZWERYFIKOWANE | N/D | n/d | NIEZWERYFIKOWANE | ? | **NIE UŻYWAĆ** |
| deps-dev | deps.dev (Google Open Source Insights) | Dane generowane: CC-BY 4.0; API: Google API Terms of Service | CC-BY 4.0 dla danych wygenerowanych przez deps.dev; dane agregowane (GitHub, GitLab, OSV,… | n/d | ciagle | NIE | **NIE UŻYWAĆ** |
| openssf-scorecard | OpenSSF Scorecard (REST API) | CDLA Permissive 2.0 (dane z REST API) | CDLA-Permissive-2.0: zachowac licencje przy udostepnianiu danych. | n/d | cotygodniowe skanowanie (>1,3 mln repozytoriow) | ? | **NIE UŻYWAĆ** |
| mitre-cwe | MITRE CWE (lista slabosci) | CWE Terms of Use (licencja MITRE, uzycie komercyjne dozwolone) | Zachowac copyright MITRE i licencje w kopiach. | 2.1 MB | kilka razy w roku (cwec_latest.xml.zip Last-Modif… | CZĘŚCIOWO | **UŻYWAĆ DOMYŚLNIE** |
| mitre-capec | MITRE CAPEC (wzorce atakow) | CAPEC Terms of Use (licencja MITRE, analogiczna do CWE) | Jak CWE (zachowac copyright MITRE). | 3.8 MB | rzadko (HEAD: Last-Modified 2023-01-24 - mozliwe,… | CZĘŚCIOWO | **UŻYWAĆ OPCJONALNIE** |
| redhat-csaf-vex | Red Hat CSAF/VEX advisories (natywne) | CC-BY 4.0 | Red Hat + link do oryginalu. | 133.4 MB | codziennie (changes.csv Last-Modified 2026-12-02 … | TAK | **UŻYWAĆ OPCJONALNIE** |
| msrc-csaf | Microsoft MSRC (CVRF API 3.0 / CSAF) | NIEZWERYFIKOWANE | N/D | n/d | miesieczny Patch Tuesday + dodatki | ? | **NIE UŻYWAĆ** |
| vulncheck-kev | VulnCheck Community KEV | VulnCheck Community: wolne z wymogiem prominentnej atrybucji | Prominentna atrybucja 'VulnCheck KEV'; szczegoly: community@vulncheck.com. | n/d | na biezaco (NIEZWERYFIKOWANE rozklad) | ? | **UŻYWAĆ OPCJONALNIE** |
| debian-security-tracker | Debian Security Tracker JSON (natywny) | NIEZWERYFIKOWANE | N/D | 95.5 MB | co kilkanascie minut-godzin (Last-Modified 2026-1… | CZĘŚCIOWO | **NIE UŻYWAĆ** |
| shadowserver-docker-scout | Shadowserver, Docker Scout i inne niezbadane | NIEZWERYFIKOWANE | N/D | n/d |  | ? | **NIE UŻYWAĆ** |

Rozmiary: suma proponowanego zestawu domyślnego OSV (16 ekosystemów językowych) ok. 313 MB (npm 223 MB); NVD roczne pliki razem ok. 253,5 MB (gz); CVE List V5 pełny zrzut 681 MB (zip); EPSS 2,9 MB; KEV 1,9 MB; endoflife 3,1 MB; CWE 0,6-2,1 MB.

## Co wyświetlić w programie (ekran „Źródła i licencje”)

Minimalny zestaw obowiązkowych not (dla zestawu domyślnego):

- **NVD:** „This product uses data from the NVD API but is not endorsed or certified by the NVD.” (nvd.nist.gov/developers/start-here; ToU API podaje wariant „uses the NVD API”). Nie przypisywać NVD zmodyfikowanej treści.
- **CVE:** „CVE® is a registered trademark of The MITRE Corporation. Use of CVE data is subject to the CVE Terms of Use: https://www.cve.org/Legal/TermsOfUse” oraz zachowana nota copyright MITRE i tekst licencji w kopiach (treść copyright designation przepisać z cve.org – NIEZWERYFIKOWANE).
- **CWE:** copyright MITRE, tekst licencji CWE ToU, „CWE is a trademark of The MITRE Corporation”.
- **CISA KEV:** CC0; nie używać logo CISA ani pieczęci DHS, nie sugerować poparcia.
- **EPSS:** „EPSS, FIRST.org” + link (atrybucja „requested”).
- **GitHub Advisory Database:** CC-BY 4.0, GitHub; wskazanie zmian („zaindeksowane lokalnie”).
- **PyPA / PSF, Go vulndb, OSS-Fuzz, EEF, Julia, Android:** CC-BY 4.0 z wymienionymi twórcami; **RustSec, GSD, Haskell, opam:** CC0; **malicious-packages, R Consortium, Bitnami, CleanStart, DHI:** Apache-2.0 (zachować notkę); **Drupal, curl, Azure Linux, BellSoft, AlmaLinux:** MIT; **Rocky:** BSD-3.
- **endoflife.date:** MIT, „Copyright 2020 endoflife.date contributors”.
- Opcjonalne: Ubuntu / Alpine (CC-BY-SA 4.0), Red Hat (CC-BY 4.0, link do oryginału), EUVD (źródło: ENISA), VulnCheck KEV (prominentna atrybucja).

---

# Sekcje per źródło

## osv-dev: OSV.dev: zrzuty hurtowe per ekosystem

**Werdykt: UŻYWAĆ DOMYŚLNIE.** Wydawca: Google / Open Source Vulnerabilities (OpenSSF osv-schema). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe:
- https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/NuGet/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Packagist/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/RubyGems/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Hex/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Pub/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/GitHub%20Actions/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Hackage/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/CRAN/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/SwiftURL/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Julia/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/opam/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/all.zip (NIE UZYWAC: 3,2 GB, zawiera Chainguard/Wolfi na licencji CC-BY-NC-ND)

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/modified_id.csv
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/<ID>.json

**(2) Format i schemat:** ZIP z plikami JSON (jeden rekord OSV na plik); modified_id.csv: 'ISO-czas,<ECOSYSTEM>/<ID>' posortowane malejaco; schemat OSV 1.9.3 (30.11.2026), w zrzutach spotykane 1.7.x-1.9.x

**(3) Rozmiar i częstotliwość:** 313.0 MB (313000051 B w polu approxSizeBytes). ciagle (obiekty w buckecie modyfikowane co kilkanascie minut do kilku godzin; modified_id.csv aktualizowany co ok. 15 min; stwierdzone: Last-Modified 2026-12-02 03:03-03:19 UTC)

**(4) Licencja / warunki:** Per zrodlo danych (CC0 / CC-BY 4.0 / CC-BY-SA 4.0 / Apache-2.0 / MIT / BSD / CC-BY-NC-ND 4.0 - patrz wpisy osv-*) (URL: https://google.github.io/osv.dev/data/)

> "Ensure your data is published under a clearly documented license that meets our data licensing requirements." (new_source.md); "the license for any contributed data source must at minimum permit OSV.dev to ingest, index, modify (enrich), and publicly redistribute the records" (new_source.md#data-licensing) [PEWNE, przeczytane w repo google/osv.dev]

**(5) Atrybucja / obowiązkowa nota:** Wymagana tam, gdzie licencja zrodla to CC-BY/CC-BY-SA/Apache: wskazac tworce (np. 'GitHub Advisory Database, CC-BY 4.0'), podac licencje i link, zaznaczyc modyfikacje (OSV wzbogaca rekordy, Czujka tez przetwarza do SQLite). Najprosciej: ekran 'Zrodla i licencje' generowany z prefiksu ID rekordu. Nota: Brak jednej wspolnej noty OSV. Zalecane: 'Dane o podatnosciach: OSV.dev (osv.dev) i jego zrodla; licencje per zrodlo na ekranie Zrodla'.

**(6) Limity i grzeczność:** Dla zrzutow GCS brak opublikowanego limitu ani wymogu klucza/User-Agent [PEWNE: strona data.md nie zawiera limitow]. Dobra praktyka: wlasny User-Agent, 1-2 polaczenia, pobranie tylko przy zmianie ETag.

**(7) Żądania warunkowe:** TAK [PEWNE, sprawdzono curl]: If-None-Match z ETagiem npm/all.zip i PyPI/all.zip oraz modified_id.csv -> 304; If-Modified-Since -> 304. Nagłówki: ETag, Last-Modified, Content-Length. Dostepne tez zapytania Range (206).

**(8) Redystrybucja:** Zrodlowe licencje pozwalaja (CC0, CC-BY, Apache, MIT) lub warunkuja (CC-BY-SA: share-alike na baze, NC-ND: nie). OSV deklaruje, ze kazda przyjeta licencja musi pozwalac na publiczna redystrybucje przez OSV, ale rzad robiacy lustro musi zachowac atrybucje per zrodlo.

**(9) Uwagi:** Domyslnie TYLKO ekosystemy pakietow jezykowych z licencjami CC0/CC-BY/Apache/MIT: npm, PyPI, crates.io, Go, Maven, NuGet, Packagist, RubyGems, Hex, Pub, GitHub Actions, Hackage, CRAN, SwiftURL, Julia, opam. Rekordy w zrzutach OSV nie niosa pola z licencja (sprawdzono: PYSEC, GHSA, DSA); licencje wynika z prefiksu ID / zrodla. OSV wzbogaca rekordy (purl, wersje, relacje) i publicznie je redystrybuuje; sam nie podaje jednej licencji dla calego agregatu. Lista ecosystems.txt (2026-12-02): AlmaLinux, Alpaquita, Alpine, Android, Azure Linux, BellSoft Hardened Containers, Bitnami, CRAN, Chainguard, CleanStart, Debian, Docker Hardened Images, Echo, GHC, GIT, GSD, GitHub Actions, Go, Hackage, Hex, Julia, Linux, Mageia, Maven, MinimOS, NuGet, OSS-Fuzz, Packagist, Pub, PyPI, Red Hat, Red Hat Lightwell, Rocky Linux, Root, RubyGems, SUSE, SwiftURL, TuxCare, UVI, Ubuntu, VSCode, [EMPTY], crates.io, npm, opam, openEuler, openSUSE. Bioconductor/all.zip zwraca 404 (nie ma w ecosystems.txt mimo wzmianki w docs; dane R w ekosystemie CRAN, 11,9 kB). Struktura: osv-dev/<ECOSYSTEM>/all.zip, wszystkie rekordy plaskie '<ID>.json'. Przyklad rekordu (PYSEC-2021-1, schema 1.7.3): {schema_version,id,published,modified,aliases:[CVE-2021-20228,GHSA-...],details,affected:[{package:{name,ecosystem,purl},ranges:[{type:ECOSYSTEM,events:[{introduced:'0'},{fixed:'2.9.19'}]}],versions:[...]}],references}. Rekordy GHSA maja database_specific:{cwe_ids,github_reviewed,nvd_published_at,severity} i severity[]. Rozmiary all.zip (bajty): npm=223064358; PyPI=38395495; crates.io=4046002; Go=13127342; Maven=10582133; NuGet=2824768; Packagist=11356929; RubyGems=5417656; Hex=1055597; Pub=25896; GitHub Actions=116292; Debian=88299030; Ubuntu=938591486; Alpine=9419176; Rocky Linux=6314494; AlmaLinux=7635238; Linux=62463201; OSS-Fuzz=3166445; Bitnami=10778437; Wolfi=326711136; Chainguard=1253679044; Red Hat=30389316; SUSE=50831115; openSUSE=23180566; MinimOS=90573008; Android=9964438; Hackage=68953; CRAN=11944; SwiftURL=113094; GIT=227642339; Alpaquita=11356836; Azure Linux=19648020; BellSoft Hardened Containers=803772; CleanStart=18940088; Docker Hardened Images=12527474; Echo=7198575; GHC=2759; GSD=5398; Julia=2724863; Mageia=6476729; Red Hat Lightwell=676190; Root=14825323; TuxCare=21438887; UVI=1054; VSCode=22596; opam=68729; openEuler=21068100. Suma proponowanego zestawu domyslnego (16 ekosystemow jezykowych) ok. 313 MB (npm = 223 MB to 71%). Przyrostowo: modified_id.csv (169 MB globalny! uzywac wersji per ekosystem np. PyPI/modified_id.csv 1,17 MB) i pobranie pojedynczych <ID>.json zamiast calego zip. Pelny all.zip (root) = 3 200 577 392 B, nie uzywac.

Źródła: https://google.github.io/osv.dev/data/, https://github.com/google/osv.dev/blob/master/docs/data.md, https://github.com/google/osv.dev/blob/master/docs/new_source.md#data-licensing, https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt, https://ossf.github.io/osv-schema/

## osv-ghsa: OSV: GitHub Advisory Database (GHSA-*)

**Werdykt: UŻYWAĆ DOMYŚLNIE.** Wydawca: OSV.dev (agregat zrodla: GHSA). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe: brak / patrz uwagi

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv

**(2) Format i schemat:** OSV JSON w zip (jak osv-dev)

**(3) Rozmiar i częstotliwość:** n/d (0 B w polu approxSizeBytes). ciagle (jak osv-dev)

**(4) Licencja / warunki:** CC-BY 4.0 (URL: https://github.com/github/advisory-database/blob/main/LICENSE.md)

> README: "This project is licensed under the terms of the CC-BY 4.0 open source license." (github/advisory-database README, sekcja License); OSV data.md: "GitHub Advisory Database ... CC-BY 4.0" [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** CC-BY 4.0: zachowac wskazanie tworcy (GitHub, Inc. / GitHub Advisory Database), URL licencji, wskazac zmiany. Proponowana linia: 'Zawiera dane z GitHub Advisory Database (CC BY 4.0, https://github.com/github/advisory-database); dane zostaly przetworzone (zaindeksowane lokalnie).' Nota: CC-BY 4.0: zachowac wskazanie tworcy (GitHub, Inc. / GitHub Advisory Database), URL licencji, wskazac zmiany. Proponowana linia: 'Zawiera dane z GitHub Advisory Database (CC BY 4.0, https://github.com/github/advisory-database); dane zostaly przetworzone (zaindeksowane lokalnie).'

**(6) Limity i grzeczność:** jak osv-dev (brak opublikowanych limitow)

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified, 304 sprawdzone)

**(8) Redystrybucja:** Tak, z atrybucja (CC-BY 4.0).

**(9) Uwagi:** Rekordy GHSA wystepuja wewnatrz zrzutow npm, PyPI, Maven, NuGet, Packagist, RubyGems, crates.io, Go, Hex, GitHub Actions itd. Najwiekszy udzial w npm (223 MB). Sciaganie repo github/advisory-database (3,6 GB na dysku GitHub) jest zbedne: GHSA sa w OSV. CC-BY 4.0 obejmuje takze prawo sui generis do baz danych (definicja 'Sui Generis Database Rights', sekcja 4 licencji) [PEWNE: przeczytano tekst licencji].

Źródła: https://google.github.io/osv.dev/data/, https://github.com/github/advisory-database/blob/main/LICENSE.md

## osv-pypa-psf: OSV: PyPA Advisory DB (PYSEC-*) i PSF (PSF-*)

**Werdykt: UŻYWAĆ DOMYŚLNIE.** Wydawca: OSV.dev (agregat zrodla: PYSEC, PSF). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe:
- https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv

**(2) Format i schemat:** OSV JSON w zip (jak osv-dev)

**(3) Rozmiar i częstotliwość:** 38.4 MB (38395495 B w polu approxSizeBytes). ciagle (jak osv-dev)

**(4) Licencja / warunki:** CC-BY 4.0 (URL: https://github.com/pypa/advisory-database/blob/main/LICENSE)

> OSV data.md: "PyPI Advisory Database ... CC-BY 4.0"; "Python Software Foundation Database ... CC-BY 4.0" [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** CC-BY 4.0: wskazac Python Packaging Authority / PSF, licencje, zmiany. Nota: CC-BY 4.0: wskazac Python Packaging Authority / PSF, licencje, zmiany.

**(6) Limity i grzeczność:** jak osv-dev (brak opublikowanych limitow)

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified, 304 sprawdzone)

**(8) Redystrybucja:** Tak, z atrybucja.

**(9) Uwagi:** Rekordy w PyPI/all.zip (38,4 MB, wiekszosc to GHSA i MAL).

Źródła: https://google.github.io/osv.dev/data/, https://github.com/pypa/advisory-database/blob/main/LICENSE

## osv-rustsec: OSV: RustSec Advisory DB (RUSTSEC-*)

**Werdykt: UŻYWAĆ DOMYŚLNIE.** Wydawca: OSV.dev (agregat zrodla: RUSTSEC). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe:
- https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv

**(2) Format i schemat:** OSV JSON w zip (jak osv-dev)

**(3) Rozmiar i częstotliwość:** 4.0 MB (4046002 B w polu approxSizeBytes). ciagle (jak osv-dev)

**(4) Licencja / warunki:** CC0 1.0 (URL: https://github.com/rustsec/advisory-db/blob/main/LICENSE.txt)

> OSV data.md: "Rust Advisory Database ... CC0 1.0" [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** Nie wymagana (CC0); grzecznosciowo wspomniec. Nota: Nie wymagana (CC0); grzecznosciowo wspomniec.

**(6) Limity i grzeczność:** jak osv-dev (brak opublikowanych limitow)

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified, 304 sprawdzone)

**(8) Redystrybucja:** Tak, bez warunkow.

**(9) Uwagi:** crates.io/all.zip = 4,0 MB (tez GHSA i MAL-).

Źródła: https://google.github.io/osv.dev/data/, https://github.com/rustsec/advisory-db/blob/main/LICENSE.txt

## osv-go-vulndb: OSV: Go Vulnerability Database (GO-*)

**Werdykt: UŻYWAĆ DOMYŚLNIE.** Wydawca: OSV.dev (agregat zrodla: GO). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe:
- https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv

**(2) Format i schemat:** OSV JSON w zip (jak osv-dev)

**(3) Rozmiar i częstotliwość:** 13.1 MB (13127342 B w polu approxSizeBytes). ciagle (jak osv-dev)

**(4) Licencja / warunki:** CC-BY 4.0 (URL: https://github.com/golang/vulndb#license)

> OSV data.md: "Go Vulnerability Database ... CC-BY 4.0" [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** CC-BY 4.0: 'The Go Authors / Go Vulnerability Database'; licencja; zmiany. Nota: CC-BY 4.0: 'The Go Authors / Go Vulnerability Database'; licencja; zmiany.

**(6) Limity i grzeczność:** jak osv-dev (brak opublikowanych limitow)

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified, 304 sprawdzone)

**(8) Redystrybucja:** Tak, z atrybucja.

**(9) Uwagi:** Go/all.zip = 13,1 MB.

Źródła: https://google.github.io/osv.dev/data/, https://github.com/golang/vulndb#license

## osv-malicious-packages: OSV: OpenSSF malicious-packages (MAL-*)

**Werdykt: UŻYWAĆ DOMYŚLNIE.** Wydawca: OSV.dev (agregat zrodla: MAL). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe: brak / patrz uwagi

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv

**(2) Format i schemat:** OSV JSON w zip (jak osv-dev)

**(3) Rozmiar i częstotliwość:** n/d (0 B w polu approxSizeBytes). ciagle (jak osv-dev)

**(4) Licencja / warunki:** Apache-2.0 (URL: https://github.com/ossf/malicious-packages/blob/main/LICENSE)

> OSV data.md: "OpenSSF Malicious Packages ... Apache 2.0"; repo ossf/malicious-packages: licencja Apache-2.0 (GitHub API) [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** Apache-2.0: zachowac informacje o licencji i znaki praw autorskich (NOTICE), oznaczyc zmiany. Linia: 'OpenSSF Malicious Packages (Apache-2.0)'. Nota: Apache-2.0: zachowac informacje o licencji i znaki praw autorskich (NOTICE), oznaczyc zmiany. Linia: 'OpenSSF Malicious Packages (Apache-2.0)'.

**(6) Limity i grzeczność:** jak osv-dev (brak opublikowanych limitow)

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified, 304 sprawdzone)

**(8) Redystrybucja:** Tak, z zachowaniem notki Apache-2.0.

**(9) Uwagi:** Raporty o zlosliwych paczkach w formacie OSV, prefiks MAL-; wchodza do zrzutow npm (w probce ostatnich ~24 MB modified_id.csv: 3506 wpisow MAL dla npm, 181 PyPI, 37 RubyGems, 5 crates.io, 4 NuGet). Osobne repo niepotrzebne: README repo mowi, ze raporty sa w formacie OSV i konsumowane z chmury OSV. MAL- sa 'wazne' dla Czujki (wykrywanie paczek zlosliwych, nie tylko podatnych); w npm to wielka czesc rekordow.

Źródła: https://google.github.io/osv.dev/data/, https://github.com/ossf/malicious-packages/blob/main/LICENSE

## osv-oss-fuzz: OSV: OSS-Fuzz (OSV-*)

**Werdykt: UŻYWAĆ OPCJONALNIE.** Wydawca: OSV.dev (agregat zrodla: OSV-*). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe:
- https://osv-vulnerabilities.storage.googleapis.com/OSS-Fuzz/all.zip

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv

**(2) Format i schemat:** OSV JSON w zip (jak osv-dev)

**(3) Rozmiar i częstotliwość:** 3.2 MB (3166445 B w polu approxSizeBytes). ciagle (jak osv-dev)

**(4) Licencja / warunki:** CC-BY 4.0 (URL: https://github.com/google/oss-fuzz-vulns/blob/main/LICENSE)

> OSV data.md: "OSS-Fuzz ... CC-BY 4.0" [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** CC-BY 4.0 (Google LLC / OSS-Fuzz). Nota: CC-BY 4.0 (Google LLC / OSS-Fuzz).

**(6) Limity i grzeczność:** jak osv-dev (brak opublikowanych limitow)

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified, 304 sprawdzone)

**(8) Redystrybucja:** Tak, z atrybucja.

**(9) Uwagi:** 3,2 MB. Rekordy o zakresach commitow (ekosystem GIT); przydatne tylko razem z dopasowaniem po commitach/C-C++.

Źródła: https://google.github.io/osv.dev/data/, https://github.com/google/oss-fuzz-vulns/blob/main/LICENSE

## osv-lang-others: OSV: pozostale zrodla jezykowe (EEF, Drupal, GSD, Hackage, R Consortium, opam, Julia, Android, curl, Chromium, SwiftURL)

**Werdykt: UŻYWAĆ DOMYŚLNIE.** Wydawca: OSV.dev (agregat zrodla: EEF, DRUPAL, HSEC, JLSEC, OSEC, ASB/PUB, CURL i inne). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe:
- https://osv-vulnerabilities.storage.googleapis.com/Hex/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Packagist/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Hackage/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/CRAN/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/SwiftURL/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Julia/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/opam/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Pub/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/GitHub%20Actions/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Android/all.zip

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv

**(2) Format i schemat:** OSV JSON w zip (jak osv-dev)

**(3) Rozmiar i częstotliwość:** 25.5 MB (25506735 B w polu approxSizeBytes). ciagle (jak osv-dev)

**(4) Licencja / warunki:** Mieszane: CC-BY 4.0 (EEF, Julia, Android), CC0 (GSD, Haskell, opam), MIT (Drupal, curl), Apache-2.0 (R Consortium, V8/Chromium) (URL: https://google.github.io/osv.dev/data/)

> OSV data.md: "Erlang Ecosystem Foundation CNA ... CC-BY 4.0"; "Haskell Security Advisories ... CC0 1.0"; "RConsortium Advisory Database ... Apache 2.0"; "opam ... CC0 1.0"; "Julia Security Advisories ... CC-BY 4.0"; "Drupal Advisory Database ... MIT"; "Android ... CC-BY 4.0"; "Curl ... MIT" [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** Atrybucja per zrodlo zgodnie z licencja (CC-BY: tworca+licencja+zmiany; MIT/Apache: noty). Nota: Atrybucja per zrodlo zgodnie z licencja (CC-BY: tworca+licencja+zmiany; MIT/Apache: noty).

**(6) Limity i grzeczność:** jak osv-dev (brak opublikowanych limitow)

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified, 304 sprawdzone)

**(8) Redystrybucja:** Tak, z warunkami zrodel.

**(9) Uwagi:** Wszystkie male (Hex 1,06 MB, Packagist 11,4 MB, Hackage 69 kB, CRAN 12 kB, SwiftURL 113 kB, Julia 2,7 MB, opam 69 kB, Pub 26 kB, GHA 116 kB, Android 10 MB). Uwaga: pozycje SwiftURL, GitHub Actions i Pub w docs sa wymienione jako ekosystemy, ale licencje rekordow to glownie GHSA (CC-BY 4.0).

Źródła: https://google.github.io/osv.dev/data/, https://google.github.io/osv.dev/data/, https://cna.erlef.org/data-licensing/, https://source.android.com/license

## osv-debian: OSV: Debian (DSA, DLA, DTSA, DEBIAN-CVE)

**Werdykt: UŻYWAĆ OPCJONALNIE.** Wydawca: OSV.dev (agregat zrodla: DSA, DLA, DTSA, DEBIAN-CVE). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe:
- https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv

**(2) Format i schemat:** OSV JSON w zip (jak osv-dev)

**(3) Rozmiar i częstotliwość:** 88.3 MB (88299030 B w polu approxSizeBytes). ciagle (jak osv-dev)

**(4) Licencja / warunki:** NIEZWERYFIKOWANE: brak jawnej licencji danych Debian Security Tracker na stronie OSV ani w znalezionych zrodlach (URL: https://google.github.io/osv.dev/data/)

> OSV data.md (sekcja Converted data): wymienia "Debian Security Advisories" bez licencji (w przeciwienstwie do Alpine SecDB z podana licencja CC-BY-SA 4.0). Debian Security Tracker: "Everything in the Debian Security Tracker is publicly available" (security-tracker.debian.org; WTORNE, z wyszukiwarki) - to dostepnosc, nie licencja.

**(5) Atrybucja / obowiązkowa nota:** Brak wymogu znanego; grzecznosciowo 'Debian Security Tracker'. Nota: Brak wymogu znanego; grzecznosciowo 'Debian Security Tracker'.

**(6) Limity i grzeczność:** jak osv-dev (brak opublikowanych limitow)

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified, 304 sprawdzone)

**(8) Redystrybucja:** NIEZNANE - nie redystrybuowac do czasu wyjasnienia.

**(9) Uwagi:** Debian/all.zip = 88,3 MB (18 100 DEBIAN-*, 6 723 DSA, 5 149 DLA w probce). Tez wlasny JSON: https://security-tracker.debian.org/tracker/data/json = 95,5 MB, Last-Modified wystepuje (If-Modified-Since -> 304), brak ETag. Licencja niewyjasniona: do wlaczenia dopiero po pisemnym potwierdzeniu (security@debian.org / team@security.debian.org) albo zostawic jako opcjonalne z ostrzezeniem 'licencja zrodla nie jest jawna'. W obecnej formie: uzytkownik wlacza swiadomie, bez redystrybucji.

Źródła: https://google.github.io/osv.dev/data/, https://google.github.io/osv.dev/data/

## osv-ubuntu: OSV: Ubuntu (UBUNTU-CVE, USN, LSN)

**Werdykt: UŻYWAĆ OPCJONALNIE.** Wydawca: OSV.dev (agregat zrodla: UBUNTU-, USN-, LSN-). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe:
- https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv

**(2) Format i schemat:** OSV JSON w zip (jak osv-dev)

**(3) Rozmiar i częstotliwość:** 938.6 MB (938591486 B w polu approxSizeBytes). ciagle (jak osv-dev)

**(4) Licencja / warunki:** CC-BY-SA 4.0 (URL: https://github.com/canonical/ubuntu-security-notices/blob/main/LICENSE)

> OSV data.md: "Ubuntu ... CC-BY-SA 4.0"; LICENSE w repo canonical/ubuntu-security-notices zaczyna sie od "Attribution-ShareAlike 4.0 International" [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** CC-BY-SA 4.0: Canonical Ltd., licencja, link, zmiany; udostepniana dalej baza z tymi danymi pod CC-BY-SA 4.0. Nota: CC-BY-SA 4.0: Canonical Ltd., licencja, link, zmiany; udostepniana dalej baza z tymi danymi pod CC-BY-SA 4.0.

**(6) Limity i grzeczność:** jak osv-dev (brak opublikowanych limitow)

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified, 304 sprawdzone)

**(8) Redystrybucja:** Tak, ale pod CC-BY-SA 4.0 (share-alike).

**(9) Uwagi:** NAJWIEKSZY zrzut dystrybucyjny: Ubuntu/all.zip = 938 591 486 B (ok. 0,9 GB; 65 315 UBUNTU-* w probce). Share-alike: baza SQLite zawierajaca przetworzone rekordy Ubuntu jest 'Adapted Material' licencjonowana CC-BY-SA przy udostepnianiu dalej (sekcja 4 licencji CC 4.0 - sui generis) [wniosek z tekstu licencji, nie opinia]. Uzycie wylacznie lokalne bez dalszego udostepniania nie uruchamia SA; lustro rzadowe z tymi danymi tak. Program (EUPL-1.2) nie jest 'adaptacja', jesli dane trzymane sa osobno. Zalecenie: trzymac dane Ubuntu w osobnym pliku/tabeli z oznaczeniem licencji; wlaczane opcjonalnie dla uzytkownikow Ubuntu.

Źródła: https://google.github.io/osv.dev/data/, https://github.com/canonical/ubuntu-security-notices/blob/main/LICENSE

## osv-alpine: OSV: Alpine (ALPINE-CVE-*; konwersja SecDB)

**Werdykt: UŻYWAĆ OPCJONALNIE.** Wydawca: OSV.dev (agregat zrodla: ALPINE-*). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe:
- https://osv-vulnerabilities.storage.googleapis.com/Alpine/all.zip

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv

**(2) Format i schemat:** OSV JSON w zip (jak osv-dev)

**(3) Rozmiar i częstotliwość:** 9.4 MB (9419176 B w polu approxSizeBytes). ciagle (jak osv-dev)

**(4) Licencja / warunki:** CC-BY-SA 4.0 (URL: https://secdb.alpinelinux.org/license.txt)

> https://secdb.alpinelinux.org/license.txt zaczyna sie: "Attribution-ShareAlike 4.0 International"; OSV: "Alpine SecDB ... CC-BY-SA 4.0" [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** CC-BY-SA 4.0 (Alpine Linux Development Team / secdb). Nota: CC-BY-SA 4.0 (Alpine Linux Development Team / secdb).

**(6) Limity i grzeczność:** jak osv-dev (brak opublikowanych limitow)

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified, 304 sprawdzone)

**(8) Redystrybucja:** Tak, pod CC-BY-SA 4.0.

**(9) Uwagi:** Alpine/all.zip = 9,4 MB. Share-alike jak Ubuntu. Wlasny feed: https://secdb.alpinelinux.org/ (nie sprawdzano rozmiarow).

Źródła: https://google.github.io/osv.dev/data/, https://secdb.alpinelinux.org/license.txt

## osv-redhat: OSV: Red Hat Security Data (RHSA/RHBA/RHEA) + CSAF/VEX

**Werdykt: UŻYWAĆ OPCJONALNIE.** Wydawca: OSV.dev (agregat zrodla: RHSA, RHBA, RHEA, RHLW). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe:
- https://osv-vulnerabilities.storage.googleapis.com/Red%20Hat/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Red%20Hat%20Lightwell/all.zip

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv

**(2) Format i schemat:** OSV JSON w zip (jak osv-dev)

**(3) Rozmiar i częstotliwość:** 31.1 MB (31065506 B w polu approxSizeBytes). ciagle (jak osv-dev)

**(4) Licencja / warunki:** CC-BY 4.0 (URL: https://security.access.redhat.com/data)

> https://security.access.redhat.com/data: "The data resources linked on this page as well as their alternative representations available through the Security Data API are licensed under the Creative Commons Attribution 4.0 International License. If you distribute this content or a modified version of it, you must provide attribution to Red Hat and provide a link to the original." [PEWNE, przeczytane]

**(5) Atrybucja / obowiązkowa nota:** Wymagana: atrybucja 'Red Hat' + link do oryginalu przy dystrybucji danych lub ich zmodyfikowanej wersji. Nota: Wymagana: atrybucja 'Red Hat' + link do oryginalu przy dystrybucji danych lub ich zmodyfikowanej wersji.

**(6) Limity i grzeczność:** jak osv-dev (brak opublikowanych limitow)

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified, 304 sprawdzone)

**(8) Redystrybucja:** Tak, z atrybucja i linkiem.

**(9) Uwagi:** Red Hat/all.zip = 30,4 MB (22 073 RHSA w probce); Lightwell 0,68 MB. Natywnie: CSAF advisories archiwum https://security.access.redhat.com/data/csaf/v2/advisories/csaf_advisories_2026-11-29.tar.zst = 133 MB (wskazuje archive_latest.txt), przyrost changes.csv (If-Modified-Since/ETag w/ W/), VEX https://security.access.redhat.com/data/csaf/v2/vex/changes.csv. Wystarczy wersja OSV (30 MB).

Źródła: https://google.github.io/osv.dev/data/, https://security.access.redhat.com/data

## osv-almalinux-rocky: OSV: AlmaLinux (ALSA) i Rocky Linux (RLSA)

**Werdykt: UŻYWAĆ OPCJONALNIE.** Wydawca: OSV.dev (agregat zrodla: ALSA, RLSA). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe:
- https://osv-vulnerabilities.storage.googleapis.com/AlmaLinux/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Rocky%20Linux/all.zip

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv

**(2) Format i schemat:** OSV JSON w zip (jak osv-dev)

**(3) Rozmiar i częstotliwość:** 13.9 MB (13949732 B w polu approxSizeBytes). ciagle (jak osv-dev)

**(4) Licencja / warunki:** MIT (AlmaLinux), BSD 3-Clause (Rocky Linux) (URL: https://rockylinux.org/licensing)

> rockylinux.org/licensing: "Begin 3-Clause BSD License / Copyright 2021 Rocky Linux Project Authors. Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met" [PEWNE; ta strona dotyczy licencji projektu i jest wskazana przez OSV jako licencja danych]; AlmaLinux: MIT wg OSV [PEWNE, licencja w repo AlmaLinux/osv-database nie czytana osobno]

**(5) Atrybucja / obowiązkowa nota:** MIT/BSD: zachowac copyright i tekst licencji. Nota: MIT/BSD: zachowac copyright i tekst licencji.

**(6) Limity i grzeczność:** jak osv-dev (brak opublikowanych limitow)

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified, 304 sprawdzone)

**(8) Redystrybucja:** Tak, z notami.

**(9) Uwagi:** 7,6 MB + 6,3 MB. Zachowac noty BSD/MIT.

Źródła: https://google.github.io/osv.dev/data/, https://rockylinux.org/licensing

## osv-vendor-permissive: OSV: obrazy/dystrybucje z licencja permisywna (Azure Linux, BellSoft/Alpaquita, CleanStart, Docker Hardened Images, Bitnami)

**Werdykt: UŻYWAĆ OPCJONALNIE.** Wydawca: OSV.dev (agregat zrodla: AZL, BELL, CLEANSTART, DHI, BIT). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe:
- https://osv-vulnerabilities.storage.googleapis.com/Azure%20Linux/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Alpaquita/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/BellSoft%20Hardened%20Containers/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/CleanStart/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Docker%20Hardened%20Images/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Bitnami/all.zip

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv

**(2) Format i schemat:** OSV JSON w zip (jak osv-dev)

**(3) Rozmiar i częstotliwość:** 74.1 MB (74054627 B w polu approxSizeBytes). ciagle (jak osv-dev)

**(4) Licencja / warunki:** MIT (Azure Linux, BellSoft) / Apache-2.0 (CleanStart, Docker Hardened Images, Bitnami) (URL: https://google.github.io/osv.dev/data/)

> OSV data.md: "Azure Linux ... MIT"; "BellSoft ... MIT"; "CleanStart ... Apache 2.0"; "Docker Hardened Images ... Apache 2.0"; "Bitnami Vulnerability Database ... Apache 2.0" [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** Zachowac noty MIT/Apache. Nota: Zachowac noty MIT/Apache.

**(6) Limity i grzeczność:** jak osv-dev (brak opublikowanych limitow)

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified, 304 sprawdzone)

**(8) Redystrybucja:** Tak, z notami.

**(9) Uwagi:** Rozmiary: Azure Linux 19,6 MB; Alpaquita 11,4 MB; BellSoft 0,8 MB; CleanStart 18,9 MB; DHI 12,5 MB; Bitnami 10,8 MB. Przydatne tylko dla uzytkownikow tych obrazow. Docker Scout: nie badano osobno (patrz DHI).

Źródła: https://google.github.io/osv.dev/data/, https://google.github.io/osv.dev/data/

## osv-chainguard-wolfi: OSV: Chainguard i Wolfi (CGA-*)

**Werdykt: NIE UŻYWAĆ.** Wydawca: OSV.dev (agregat zrodla: CGA). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe:
- https://osv-vulnerabilities.storage.googleapis.com/Chainguard/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Wolfi/all.zip

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv

**(2) Format i schemat:** OSV JSON w zip (jak osv-dev)

**(3) Rozmiar i częstotliwość:** 1580.4 MB (1580390180 B w polu approxSizeBytes). ciagle (jak osv-dev)

**(4) Licencja / warunki:** CC-BY-NC-ND 4.0 + Chainguard License for Commercial Scanners (URL: https://github.com/chainguard-dev/vulnerability-scanner-support/blob/main/docs/foundational_concepts.md#security-feeds)

> "This OSV feed is licensed under Creative Commons Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0), provided, however, the Chainguard License for Commercial Scanners shall apply to Commercial Scanners available at https://www.chainguard.dev/legal/chainguard-license-for-commercial-scanners, as such terms are defined therein." (foundational_concepts.md) [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** N/D (nie uzywac). Nota: N/D (nie uzywac).

**(6) Limity i grzeczność:** jak osv-dev (brak opublikowanych limitow)

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified, 304 sprawdzone)

**(8) Redystrybucja:** NIE.

**(9) Uwagi:** PULAPKA: Chainguard/all.zip = 1,25 GB, Wolfi/all.zip = 327 MB (CGA = 151 886 + 29 487 rekordow w probce). NC-ND zabrania uzycia komercyjnego i zmian (zaindeksowanie do SQLite i wzbogacenie to 'derivative'), a licencja dla 'Commercial Scanners' ogranicza tez uzycie przez skanery komercyjne. Czujka jest darmowa, ale rzad/organizacje moga jej uzywac w kontekscie komercyjnym i dane trafialyby do lustra: ryzyko zbyt duze. Takze NIE pobierac root all.zip (3,2 GB), bo zawiera ten ekosystem.

Źródła: https://google.github.io/osv.dev/data/, https://github.com/chainguard-dev/vulnerability-scanner-support/blob/main/docs/foundational_concepts.md#security-feeds

## osv-git-linux: OSV: ekosystemy GIT (227 MB) i Linux (62 MB)

**Werdykt: UŻYWAĆ OPCJONALNIE.** Wydawca: OSV.dev (agregat zrodla: CVE-* (GIT/Linux), EEF, OSEC). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe:
- https://osv-vulnerabilities.storage.googleapis.com/GIT/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Linux/all.zip

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv

**(2) Format i schemat:** OSV JSON w zip (jak osv-dev)

**(3) Rozmiar i częstotliwość:** 290.1 MB (290105540 B w polu approxSizeBytes). ciagle (jak osv-dev)

**(4) Licencja / warunki:** NIEZWERYFIKOWANE jako zrodlo OSV; tresc pochodzi z rekordow CVE (kernel.org CNA, NVD) objetych CVE ToU / domena publiczna NVD (URL: https://google.github.io/osv.dev/data/)

> OSV data.md wymienia "Git (including C/C++)" i "Linux kernel" w ekosystemach, ale nie podaje dla nich licencji (konwersja NVD CVE dla OSS: osv-output w cve-osv-conversion) [PEWNE co do braku wpisu licencyjnego]

**(5) Atrybucja / obowiązkowa nota:** Wg CVE ToU: zachowac copyright MITRE i licencje. Nota: Wg CVE ToU: zachowac copyright MITRE i licencje.

**(6) Limity i grzeczność:** jak osv-dev (brak opublikowanych limitow)

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified, 304 sprawdzone)

**(8) Redystrybucja:** Raczej tak dla tresci CVE (CVE ToU), niepewne dla wzbogacen OSV.

**(9) Uwagi:** GIT/all.zip = 227 642 339 B; Linux/all.zip = 62 463 201 B. Potrzebne do dopasowania po zakresach commitow (C/C++, vendored libs) i do jadra Linux. Wartosc: wysoka dla C/C++, ale licencja agregatu niejasna. Zalecenie: opcjonalnie, z komunikatem, ze zrodlem sa rekordy CVE (CVE ToU) + wzbogacenie OSV; wyjasnic z zespolem OSV.

Źródła: https://google.github.io/osv.dev/data/, https://google.github.io/osv.dev/data/

## osv-unlisted-distros: OSV: dystrybucje bez licencji w docs (SUSE, openSUSE, Mageia, openEuler, TuxCare, Echo, Root, MinimOS)

**Werdykt: NIE UŻYWAĆ.** Wydawca: OSV.dev (agregat zrodla: SUSE-, openSUSE-, MGASA, OESA, CLSA, ECHO-, ROOT-, MINI-). Strona: https://osv.dev

**(1) Adresy pobierania**

Hurtowe:
- https://osv-vulnerabilities.storage.googleapis.com/SUSE/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/openSUSE/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Mageia/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/openEuler/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/TuxCare/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Echo/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/Root/all.zip
- https://osv-vulnerabilities.storage.googleapis.com/MinimOS/all.zip

Przyrostowe / pomocnicze:
- https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/modified_id.csv

**(2) Format i schemat:** OSV JSON w zip (jak osv-dev)

**(3) Rozmiar i częstotliwość:** 235.6 MB (235592303 B w polu approxSizeBytes). ciagle (jak osv-dev)

**(4) Licencja / warunki:** NIEZWERYFIKOWANE: ich licencji nie ma na stronie data.md OSV (wersja z 2026-12-02) (URL: https://google.github.io/osv.dev/data/)

> OSV data.md (master) nie zawiera licencji dla tych zrodel; wpis Root: "Root ... " w liscie ekosystemow bez licencji [PEWNE co do braku informacji; licencje moga istniec u dostawcow]

**(5) Atrybucja / obowiązkowa nota:** N/D Nota: N/D

**(6) Limity i grzeczność:** jak osv-dev (brak opublikowanych limitow)

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified, 304 sprawdzone)

**(8) Redystrybucja:** NIEZNANE.

**(9) Uwagi:** Rozmiary: SUSE 50,8 MB; openSUSE 23,2 MB; Mageia 6,5 MB; openEuler 21,1 MB; TuxCare 21,4 MB; Echo 7,2 MB; Root 14,8 MB; MinimOS 90,6 MB. Warunek wlaczenia: sprawdzic licencje u dostawcy i dopisac do bialej listy. (Szacunek: SUSE publikuje OSV z wlasna licencja, ale NIE potwierdzono.)

Źródła: https://google.github.io/osv.dev/data/, https://google.github.io/osv.dev/data/

## cisa-kev: CISA Known Exploited Vulnerabilities (KEV)

**Werdykt: UŻYWAĆ DOMYŚLNIE.** Wydawca: CISA (USA). Strona: https://www.cisa.gov/known-exploited-vulnerabilities-catalog

**(1) Adresy pobierania**

Hurtowe:
- https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv
- https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json

**(2) Format i schemat:** JSON (catalogVersion, dateReleased, count, vulnerabilities[]) i CSV (cveID,vendorProject,product,vulnerabilityName,dateAdded,shortDescription,requiredAction,dueDate,knownRansomwareCampaignUse,forensicTriage,notes,cwes); JSON Schema

**(3) Rozmiar i częstotliwość:** 1.9 MB (1907769 B w polu approxSizeBytes). na biezaco przy dodaniu wpisu (kilka razy w tygodniu); stan 2026-12-02: catalogVersion 2026.11.30, dateReleased 2026-11-30T19:44:39Z, count 1810; strona nie podaje harmonogramu

**(4) Licencja / warunki:** Creative Commons CC0 1.0 Universal (URL: https://www.cisa.gov/sites/default/files/licenses/kev/license.txt)

> "The KEV database is distributed under the Creative Commons 0 1.0 License. You may use this data in any legal manner but note that information provided at any 3rd party links included in the KEV database are bound by the policies and licenses of those 3rd party websites. Use of the information does not authorize you to use the CISA Logo or DHS Seal, nor should such use be interpreted as an endorsement by CISA or DHS." [PEWNE, pobrano license.txt]

**(5) Atrybucja / obowiązkowa nota:** Niewymagana (CC0). Zalecane grzecznosciowo: 'Zrodlo: CISA KEV'. Nota: Nie uzywac logo CISA ani pieczeci DHS; nie sugerowac poparcia. Linki zewnetrzne w polu 'notes' podlegaja licencjom stron docelowych.

**(6) Limity i grzeczność:** Brak opublikowanego; statyczny plik; sprawdzac nie czesciej niz co kilka godzin; wlasny User-Agent.

**(7) Żądania warunkowe:** Czesciowo [PEWNE, curl]: If-Modified-Since -> 304; If-None-Match na silnym ETagu zwrocil 200 (ETag '1d1c39-66183a3f000a8' zalezny od kodowania). Uzywac Last-Modified.

**(8) Redystrybucja:** Tak, bez ograniczen (CC0).

**(9) Uwagi:** Przykladowy rekord: {cveID:'CVE-2026-125160',vendorProject:'TYPO3',product:'TYPO3 CMS',vulnerabilityName:'...',dateAdded:'2026-11-30',shortDescription,requiredAction,dueDate:'2026-12-14',knownRansomwareCampaignUse:'Unknown',forensicTriage:'No',notes:'...',cwes:[...]}. Wymog w requiredAction odwoluje sie do BOD 26-04. Strona katalogu nie ma tekstu licencji; link 'License' prowadzi do license.txt.

Źródła: https://www.cisa.gov/known-exploited-vulnerabilities-catalog, https://www.cisa.gov/sites/default/files/licenses/kev/license.txt

## first-epss: FIRST EPSS (Exploit Prediction Scoring System)

**Werdykt: UŻYWAĆ DOMYŚLNIE.** Wydawca: FIRST.org; wyniki generuje Empirical Security. Strona: https://www.first.org/epss/

**(1) Adresy pobierania**

Hurtowe:
- https://epss.empiricalsecurity.com/epss_scores-current.csv.gz

Przyrostowe / pomocnicze:
- https://epss.empiricalsecurity.com/epss_scores-YYYY-MM-DD.csv.gz
- https://github.com/empiricalsec/epss_scores (archiwum od 2021-04-14)

**(2) Format i schemat:** CSV gzip; pierwsza linia komentarz '#model_version:v2026.06.15,score_date:2026-12-01T12:00:22Z', naglowek 'cve,epss,percentile', np. 'CVE-1999-0001,0.04753,0.92074'

**(3) Rozmiar i częstotliwość:** 2.9 MB (2914941 B w polu approxSizeBytes). codziennie (ok. 12:00-13:30 UTC; plik z 2026-12-01: Last-Modified 2026-12-01 13:30:37 GMT); model v5 (v2026.06.15) od 2026-06-15

**(4) Licencja / warunki:** Wolne i otwarte; brak nazwanej licencji (atrybucja prosba) (URL: https://www.first.org/epss/faq)

> FAQ: "EPSS scores are published freely via CSV download and API with no registration required. Attribution is requested when EPSS data is used in publications or products."; strona Get the Data: "EPSS scores are published daily, free of charge, with no registration required." [PEWNE, przeczytane w przegladarce]

**(5) Atrybucja / obowiązkowa nota:** Zalecana ('requested'): wskazac EPSS/FIRST (np. 'EPSS, FIRST.org, https://www.first.org/epss/'). Dokladna zalecana formula cytowania NIEZWERYFIKOWANA (strona 'Get the Data' jej nie podaje w przeczytanym fragmencie). Nota: Brak obowiazkowej noty; wyswietlic atrybucje EPSS/FIRST przy kolumnie wyniku.

**(6) Limity i grzeczność:** API (https://api.first.org/data/v1/epss) jest do pojedynczych zapytan: "It should not be used for bulk downloads or to keep a local copy of all scores in sync; the daily CSV or the GitHub repository is the right mechanism for that." Uzywac dziennego CSV. Zapytania API o konkretne CVE ujawnialyby dane, wiec w Czujce wylacznie CSV.

**(7) Żądania warunkowe:** TAK [PEWNE, curl]: ETag i Last-Modified; If-None-Match -> 304, If-Modified-Since -> 304. Stary adres epss.cyentia.com robi 301 na epss.empiricalsecurity.com; '-current' robi 302 na plik z data.

**(8) Redystrybucja:** Brak jawnego zakazu; 'published freely to the community'. Wymagana atrybucja z prosby. Dla lustra rzadowego zalecane potwierdzenie mailowe z FIRST.

**(9) Uwagi:** Zmiana modelu co ok. rok powoduje skok wartosci (v5 od 2026-06-15). Wersje wynikow warto trzymac z model_version z naglowka CSV. EUVD tez przenosi EPSS ('epss' w rekordzie).

Źródła: https://www.first.org/epss/data, https://www.first.org/epss/faq, https://api.first.org/data/v1/epss

## enisa-euvd: ENISA European Union Vulnerability Database (EUVD)

**Werdykt: UŻYWAĆ OPCJONALNIE.** Wydawca: ENISA. Strona: https://euvd.enisa.europa.eu/

**(1) Adresy pobierania**

Hurtowe:
- https://euvdservices.enisa.europa.eu/api/dump/cve-euvd-mapping
- https://euvdservices.enisa.europa.eu/api/kev/dump

Przyrostowe / pomocnicze:
- https://euvdservices.enisa.europa.eu/api/search?fromUpdatedDate=YYYY-MM-DD&size=100&page=N
- https://euvdservices.enisa.europa.eu/api/lastvulnerabilities
- https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities
- https://euvdservices.enisa.europa.eu/api/criticalvulnerabilities
- https://euvdservices.enisa.europa.eu/api/enisaid?id=<EUVD|CVE>
- https://euvdservices.enisa.europa.eu/api/advisory?id=<ID>

**(2) Format i schemat:** JSON REST (pola: id, enisaUuid, description, datePublished, dateUpdated, baseScore, baseScoreVersion, baseScoreVector, references, aliases (CVE, GHSA), assigner, epss, enisaIdProduct, enisaIdVendor); dump mapowania CSV 'euvd_id,cve_id'; dump KEV JSON [{cveId,euvdId,dateAdded,sources:[cisa_kev,eukev_kev]}]

**(3) Rozmiar i częstotliwość:** 12.9 MB (12947114 B w polu approxSizeBytes). API na biezaco; dumpy codziennie o 07:00 UTC (wg apidoc). Stan: 434 164 rekordow (/api/search, 4 342 stron po 100)

**(4) Licencja / warunki:** Brak jawnej licencji danych EUVD; ogolna zgoda ENISA na powielanie materialow strony ze wskazaniem zrodla (URL: https://www.enisa.europa.eu/about-enisa/legal-notice/legal-notice)

> Legal Notice ENISA: "Reproduction of ENISA material published on this website is authorized, provided the source is acknowledged, unless it is stated otherwise." oraz "In the context of ENISA's IPR policy, the general principle is free access under open licenses." (1.2 Authorization, 1.4 IPR Policy) [PEWNE, przeczytane; to dotyczy strony ENISA, nie jest wyraznie rozciagniete na API/dane EUVD - NIEZWERYFIKOWANE co do API]

**(5) Atrybucja / obowiązkowa nota:** Wskazac zrodlo: 'European Union Vulnerability Database (EUVD), ENISA, euvd.enisa.europa.eu'. Nota: Wskazanie zrodla (ENISA). Logo ENISA wylacznie do prasy/mediow.

**(6) Limity i grzeczność:** Brak opublikowanych limitow w apidoc (https://euvd.enisa.europa.eu/apidoc, brak klucza/naglowkow). /api/search: maks. 100 rekordow na zadanie (size), page od 0. Endpointy 'last/exploited/critical': maks. 8 rekordow. Zalecenie: <=1 zapytanie/s, wlasny User-Agent (artykul branzowy wspomina ograniczenia wydajnosci przy automatyzacji, WTORNE).

**(7) Żądania warunkowe:** NIE [PEWNE, curl]: brak ETag/Last-Modified na API i dumpach (If-None-Match/If-Modified-Since zwracaja 200). Przyrost przez fromUpdatedDate/toUpdatedDate.

**(8) Redystrybucja:** Niejasne dla API; ENISA to agencja UE, wiec to jedno z nielicznych zrodel, gdzie prawo sui generis (art. 7 dyr. 96/9/WE) moze realnie istniec. Wymaga potwierdzenia pisemnego (info@enisa.europa.eu) przed mirrorem.

**(9) Uwagi:** Mapowanie EUVD<->CVE: dump CSV (12,7 MB, naglowek 'euvd_id,cve_id', np. EUVD-1999-0001,CVE-1999-0001) lub pole 'aliases' w rekordzie, lub /api/enisaid?id=CVE-2024-3400. Pelny skan API = ok. 4 300 zadan po 100 rekordow: ciezkie bez zgody; w Czujce: bierz dump mapowania i KEV dump (uzupelnia EU KEV 'eukev_kev'), a pelne rekordy EUVD tylko przyrostowo (fromUpdatedDate) i opcjonalnie. FAQ: dane EUVD pochodza z CVE, GHSA, JVN iPedia, GSD i CSIRT-ow, wzbogacone o KEV i EPSS (czyli duzo tresci jest wtorne wzgledem zrodel, ktorych licencje stoja wyzej). Dodatkowo: wlasna wartosc to tylko ID EUVD i oznaczenia EU KEV.

Źródła: https://euvd.enisa.europa.eu/apidoc, https://euvd.enisa.europa.eu/faq, https://www.enisa.europa.eu/about-enisa/legal-notice/legal-notice

## nvd-feeds: NVD (NIST): JSON data feeds 2.0

**Werdykt: UŻYWAĆ DOMYŚLNIE.** Wydawca: NIST. Strona: https://nvd.nist.gov/vuln/data-feeds

**(1) Adresy pobierania**

Hurtowe:
- https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<ROK>.json.gz (2002..2026; lacznie ok. 253,5 MB gz)
- https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz (50,9 MB)
- https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2025.json.gz (25,9 MB)

Przyrostowe / pomocnicze:
- https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz (5,6 MB)
- https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz (2,4 MB)
- https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.meta
- https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<ROK>.meta

**(2) Format i schemat:** JSON gzip (CVE API 2.0 schema; w .meta: lastModifiedDate, size, zipSize, gzSize, sha256). Feedy 1.1 zwracaja 403 (wycofane).

**(3) Rozmiar i częstotliwość:** 253.5 MB (253546766 B w polu approxSizeBytes). modified/recent co ok. 2 h (Last-Modified modified: 2026-12-02 01:15:07 GMT); pliki roczne aktualizowane przy zmianach rocznika (2025: 2026-12-01 08:15)

**(4) Licencja / warunki:** Domena publiczna (publikacje NIST, 17 U.S.C.) + proszona nota (URL: https://nvd.nist.gov/developers/start-here)

> "All NIST publications are available in the public domain according to Title 17 of the United States Code, however services which utilize or access the NVD are asked to display the following notice prominently within the application: 'This product uses data from the NVD API but is not endorsed or certified by the NVD.' You may use the NVD name to identify the source of the data. You may not use the NVD name, to imply endorsement of any product, service, or entity, not-for-profit, commercial or otherwise." (nvd.nist.gov/developers/start-here) [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** Proszona prominentna nota (ponizej) i prawo uzycia nazwy NVD wylacznie do wskazania zrodla. Nota: "This product uses data from the NVD API but is not endorsed or certified by the NVD." (start-here). Terms of Use API podaje wariant: "This product uses the NVD API but is not endorsed or certified by the NVD." - wyswietlac oba nie trzeba; zalecany wariant ze start-here, a przy API ToU wariant bez 'data from'. Zmodyfikowanej tresci nie wolno przypisywac NVD ("If you modify the content accessed through the API, you may not attribute the source as the NVD.").

**(6) Limity i grzeczność:** Feedy to statyczne pliki: limit nieopublikowany; limity dotycza API. Dobra praktyka: pobierac modified co >=2 h, roczne tylko przy zmianie.

**(7) Żądania warunkowe:** TAK [PEWNE, curl]: modified.json.gz: If-None-Match -> 304 i If-Modified-Since -> 304 (ETag typu '"80df4491fa81dd1:0"'); .meta daje SHA-256 do weryfikacji.

**(8) Redystrybucja:** Tak (domena publiczna w USA; nota proszona). Uwaga: opisy CVE wewnatrz pochodza z listy CVE (CVE ToU: zachowac copyright MITRE).

**(9) Uwagi:** Wazne, bo NVD daje CVSS, CWE, konfiguracje CPE i referencje. Sam program moze stosowac NVD tylko jako warstwe wzbogacajaca do CVE z cvelistV5 (primary). Sprawdzono: CPE dictionary https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0.tar.gz = 85,5 MB; CPE match https://nvd.nist.gov/feeds/json/cpematch/2.0/nvdcpematch-2.0.tar.gz = 921 MB (aktualizacja 2026-12-01 05:00) - patrz wpis nvd-cpe. Pliki roczne od 2002; 2026 ma juz 50,9 MB (najwiekszy rocznik).

Źródła: https://nvd.nist.gov/developers/start-here, https://nvd.nist.gov/developers/terms-of-use, https://nvd.nist.gov/vuln/data-feeds

## nvd-api: NVD API 2.0

**Werdykt: UŻYWAĆ OPCJONALNIE.** Wydawca: NIST. Strona: https://nvd.nist.gov/developers/vulnerabilities

**(1) Adresy pobierania**

Hurtowe:
- https://services.nvd.nist.gov/rest/json/cves/2.0 (startIndex=0, resultsPerPage domyslnie)

Przyrostowe / pomocnicze:
- https://services.nvd.nist.gov/rest/json/cves/2.0?lastModStartDate=<ISO>&lastModEndDate=<ISO>

**(2) Format i schemat:** JSON (CVE API 2.0)

**(3) Rozmiar i częstotliwość:** n/d (0 B w polu approxSizeBytes). na biezaco

**(4) Licencja / warunki:** NVD API Terms of Use / domena publiczna (URL: https://nvd.nist.gov/developers/terms-of-use)

> "Services which utilize or access the NVD API are asked to display the following notice prominently within the application: 'This product uses the NVD API but is not endorsed or certified by the NVD.'" ; "Keys should not be used by, or shared with, individuals or organizations other than the original requestor." [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** Jak nvd-feeds. Nota: Nota z ToU (patrz licence.quote).

**(6) Limity i grzeczność:** "The public rate limit (without an API key) is 5 requests in a rolling 30 second window; the rate limit with an API key is 50 requests in a rolling 30 second window." Zalecenie: sen 6 s miedzy zadaniami; aktualizacja nie czesciej niz co 2 h z lastModStartDate=czas ostatniego rekordu; domyslne resultsPerPage; klucz wolny od oplat, powiazany z jednym adresem e-mail, nie wolno go wspoldzielic (czyli nie wbudowywac wspolnego klucza w otwarty program).

**(7) Żądania warunkowe:** NIE dotyczy (API); uzywac lastModStartDate.

**(8) Redystrybucja:** Tak (domena publiczna); klucza nie wolno udostepniac.

**(9) Uwagi:** Po co: uzupelnienie luk po feedach, gdy uzytkownik poda wlasny klucz. Domyslnie niepotrzebne, bo feedy daja to samo. Zapytania o pojedyncze CVE/CPE przez API ujawnialyby pakiety, wiec tylko tryb hurtowy (startIndex/lastMod).

Źródła: https://nvd.nist.gov/developers/start-here, https://nvd.nist.gov/developers/terms-of-use

## nvd-cpe: NVD: CPE Dictionary i CPE Match feed

**Werdykt: UŻYWAĆ OPCJONALNIE.** Wydawca: NIST. Strona: https://nvd.nist.gov/products/cpe

**(1) Adresy pobierania**

Hurtowe:
- https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0.tar.gz
- https://nvd.nist.gov/feeds/json/cpematch/2.0/nvdcpematch-2.0.tar.gz

**(2) Format i schemat:** tar.gz z JSON (CPE API 2.0 / CPE Match 2.0)

**(3) Rozmiar i częstotliwość:** 1006.8 MB (1006835455 B w polu approxSizeBytes). dziennie (Last-Modified 2026-12-01 05:00:12 GMT)

**(4) Licencja / warunki:** Domena publiczna + nota NVD (URL: https://nvd.nist.gov/developers/start-here)

> jak nvd-feeds [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** Jak nvd-feeds. Nota: Jak nvd-feeds.

**(6) Limity i grzeczność:** Nieopublikowany (statyczne pliki).

**(7) Żądania warunkowe:** TAK (ETag/Last-Modified obecne; test 304 wykonano na modified.json.gz, nie na tym pliku - NIEZWERYFIKOWANE dla tego pliku)

**(8) Redystrybucja:** Tak.

**(9) Uwagi:** 921 MB (CPE match) to ciezki, rzadko potrzebny dodatek (potrzebny do dopasowania oprogramowania po CPE, nie pakietow). Domyslnie nie.

Źródła: https://nvd.nist.gov/developers/start-here

## cvelist-v5: CVE List V5 (CVEProject/cvelistV5)

**Werdykt: UŻYWAĆ DOMYŚLNIE.** Wydawca: CVE Program / MITRE / CISA. Strona: https://github.com/CVEProject/cvelistV5

**(1) Adresy pobierania**

Hurtowe:
- https://github.com/CVEProject/cvelistV5/releases/latest (zasob: <data>_all_CVEs_at_midnight.zip.zip, 680 914 918 B)

Przyrostowe / pomocnicze:
- https://github.com/CVEProject/cvelistV5/releases (zasob: <data>_delta_CVEs_at_<HH>00Z.zip, np. 26 010 B za 2h)
- https://api.github.com/repos/CVEProject/cvelistV5/releases/latest

**(2) Format i schemat:** ZIP z plikami JSON w formacie CVE Record Format 5.x (dataVersion 5.1; containers.cna + containers.adp[]); sciezki cves/<rok>/<NNxxx>/CVE-ROK-N.json

**(3) Rozmiar i częstotliwość:** 680.9 MB (680914918 B w polu approxSizeBytes). release godzinny (tag cve_2026-12-02_0200Z opublikowany 2026-12-02 02:35 UTC); repo aktualizowane co ok. 7 min wg README; pelny zrzut 'at midnight' codziennie

**(4) Licencja / warunki:** CVE Program Terms of Use (licencja MITRE, perpetual/royalty-free/irrevocable; SPDX: CVE-ToU) (URL: https://www.cve.org/Legal/TermsOfUse)

> "CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy." [PEWNE, przeczytane na cve.org/Legal/TermsOfUse]; README cvelistV5: "You may search, download, and use the content hosted in this repository, per the CVE Program Terms of Use." [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** Zachowac 'MITRE's copyright designation' i tekst licencji (wymog warunkowy licencji). Zalecany tekst na ekranie Zrodla: 'CVE(R) is a registered trademark of The MITRE Corporation. Copyright (c) The MITRE Corporation. Uzycie wg CVE Terms of Use: https://www.cve.org/Legal/TermsOfUse'. Dokladna tresc copyright designation z naglowka cve.org jest do przepisania z https://www.cve.org/ - NIEZWERYFIKOWANE. Nota: Copyright MITRE + tekst licencji CVE Usage (patrz wyzej) w kazdej kopii/lustrze.

**(6) Limity i grzeczność:** Repo GitHub: pobieranie zasobow release przez github.com/.../releases/download nie ma limitu API; API api.github.com 60 zapytan/h bez tokenu (X-RateLimit-Limit: 60 stwierdzone). Uzywac bezposrednich URL zasobow.

**(7) Żądania warunkowe:** API GitHub: ETag/Last-Modified obecne (api.github.com; W/ETag). Zasoby release: CDN GitHub (Last-Modified/ETag standardowo; nie testowano 304 - NIEZWERYFIKOWANE).

**(8) Redystrybucja:** Tak, z zachowaniem noty copyright i licencji MITRE (sublicense, distribute dozwolone).

**(9) Uwagi:** To glowny, autorytatywny zrodlowy zbior CVE (CNA container: opisy, affected, references; ADP: CISA-ADP z SSVC/KEV, czesto tez CWE i CVSS). Starsze formaty (CSV/HTML/XML/CVRF) zakonczone 2024-06-30. Wzorzec przyrostowy: raz pobierz _all_CVEs_at_midnight.zip.zip, potem kolejne delta_* (kazdy godzinny release ma tez wlasny, wspolny zip midnight, wiec pelny jest ten sam w obrebie doby). Sprawdz kolejnosc delta po tagu cve_<data>_<HH>00Z. Rozmiar 681 MB jest zip-em; po rozpakowaniu kilkaset tys. malych plikow JSON.

Źródła: https://github.com/CVEProject/cvelistV5, https://www.cve.org/Legal/TermsOfUse, https://api.github.com/repos/CVEProject/cvelistV5/releases/latest

## cisa-vulnrichment: CISA Vulnrichment (SSVC, CWE, CVSS w kontenerze ADP)

**Werdykt: UŻYWAĆ DOMYŚLNIE.** Wydawca: CISA. Strona: https://github.com/cisagov/vulnrichment

**(1) Adresy pobierania**

Hurtowe:
- (w cvelistV5: containers.adp[providerMetadata.shortName='CISA-ADP'].metrics[].other.type='ssvc')
- https://github.com/cisagov/vulnrichment (repo, gałąź develop; 433 MB na dysku GitHub)

Przyrostowe / pomocnicze:
- (delty cvelistV5)

**(2) Format i schemat:** Rekordy CVE 5.x; SSVC: {type:'ssvc',content:{id,role:'CISA Coordinator',options:[{Exploitation:'active|poc|none'},{Automatable:'yes|no'},{'Technical Impact':'total|partial'}],version:'2.0.3',timestamp}}; takze {type:'kev',content:{dateAdded,reference}}

**(3) Rozmiar i częstotliwość:** n/d (0 B w polu approxSizeBytes). razem z cvelistV5 (wyniki wracaja do korpusu CVE przez program ADP)

**(4) Licencja / warunki:** Repozytorium: CC0 1.0; w rekordach CVE: CVE Terms of Use (URL: https://github.com/cisagov/vulnrichment/blob/develop/LICENSE)

> LICENSE w repo cisagov/vulnrichment: "Creative Commons Legal Code / CC0 1.0 Universal" (GitHub API: spdx_id CC0-1.0) [PEWNE]; README: "Downstream consumers need not fork and track this GitHub repo if they are already consuming live CVE data." [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** CC0 w repo: niewymagana; w rekordach CVE obowiazuje nota MITRE (patrz cvelist-v5). Zalecane: 'Enrichment: CISA Vulnrichment (SSVC)'. Nota: Jak cvelist-v5.

**(6) Limity i grzeczność:** Jak cvelist-v5.

**(7) Żądania warunkowe:** Jak cvelist-v5.

**(8) Redystrybucja:** Tak.

**(9) Uwagi:** SSVC sprawdzony na CVE-2024-3400: Exploitation=active, Automatable=yes, Technical Impact=total (wersja drzewa 2.0.3, rola CISA Coordinator). Nie wszystkie CVE maja ADP; README: SSVC dla kazdego ocenionego rekordu, CWE/CVSS tylko dla czesci. Osobny klon repo jest zbedny.

Źródła: https://github.com/cisagov/vulnrichment, https://github.com/CVEProject/cvelistV5

## endoflife-date: endoflife.date API v1

**Werdykt: UŻYWAĆ DOMYŚLNIE.** Wydawca: endoflife.date (spolecznosc), hosting Netlify. Strona: https://endoflife.date

**(1) Adresy pobierania**

Hurtowe:
- https://endoflife.date/api/v1/products/full (3,08 MB, 490 produktow)
- https://endoflife.date/api/v1/products (87,8 kB, same nazwy/skrot)

Przyrostowe / pomocnicze:
- https://endoflife.date/api/v1/products/<produkt>
- https://endoflife.date/api/v1/products/<produkt>/releases/<release>
- https://endoflife.date/api/v1/categories
- https://endoflife.date/docs/api/v1/openapi.yml

**(2) Format i schemat:** JSON {schema_version:'1.2.1',generated_at,total:490,result:[{name,aliases,label,category,tags,versionCommand,identifiers:[{type:'purl',id}],labels,links,releases:[{name,codename,label,releaseDate,isLts,ltsFrom,isEol,eolFrom,isMaintained,latest:{name,date,link},custom}]}]}

**(3) Rozmiar i częstotliwość:** 3.1 MB (3079205 B w polu approxSizeBytes). wiele razy dziennie (generated_at 2026-12-02T03:10:49+00:00; repo pushed_at 2026-12-02 03:08)

**(4) Licencja / warunki:** MIT License (URL: https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE)

> README: "Licensed under the MIT License."; LICENSE: "Copyright 2020 endoflife.date contributors. Permission is hereby granted, free of charge, to any person obtaining a copy of this software ..." [PEWNE, repo endoflife-date/endoflife.date i release-data: oba MIT wg GitHub API; zalozenie, ze dane API = dane z repo -> WTORNE]

**(5) Atrybucja / obowiązkowa nota:** MIT: zachowac nota praw autorskich 'Copyright 2020 endoflife.date contributors' i tekst licencji MIT w 'Zrodlach'. Nota: Nota MIT w ekranie Zrodla.

**(6) Limity i grzeczność:** Brak limitu liczbowego; dokumentacja OpenAPI: 429 'Too Many Requests' z mozliwym Retry-After; hosting Netlify (mozliwe 502/503); wymog: kierowac sie 301 (zmiany nazw produktow). User-Agent nie jest wymagany. Zalecenie: jedno pobranie /products/full na dobe.

**(7) Żądania warunkowe:** TAK [PEWNE, curl]: ETag '"07eea4533f5c72821c9142bd7f0f41ea-ssl"'; If-None-Match -> 304; Cache-Control: public,max-age=0,must-revalidate; If-Modified-Since -> 200 (brak Last-Modified). API opisuje 304.

**(8) Redystrybucja:** Tak (MIT) z zachowaniem noty.

**(9) Uwagi:** Przydatne do: 'wersja jest po EOL / bez wsparcia' + identyfikatory purl (pkg:npm/..., pkg:github/...). API jest w Beta (README), zmiany niezgodne wsteczne mozliwe; schema_version 1.2.1; zachowac zgodnosc z 301 i nowymi polami. Wiele pol 'custom'.

Źródła: https://endoflife.date/docs/api/v1/, https://github.com/endoflife-date/endoflife.date, https://github.com/endoflife-date/release-data

## github-advisory-database: GitHub Advisory Database (repo github/advisory-database)

**Werdykt: NIE UŻYWAĆ.** Wydawca: GitHub, Inc.. Strona: https://github.com/github/advisory-database

**(1) Adresy pobierania**

Hurtowe:
- https://github.com/github/advisory-database (git clone; 3,6 GB wg GitHub API)

Przyrostowe / pomocnicze:
- git fetch
- https://api.github.com/advisories (REST, limit 60/h bez tokenu)

**(2) Format i schemat:** Pliki JSON OSV w katalogu advisories/{github-reviewed,unreviewed}/ROK/MIES/GHSA-*/

**(3) Rozmiar i częstotliwość:** 3697.5 MB (3697455104 B w polu approxSizeBytes). kilka razy dziennie (pushed_at 2026-12-02 01:49)

**(4) Licencja / warunki:** CC-BY 4.0 (URL: https://github.com/github/advisory-database/blob/main/LICENSE.md)

> README (sekcja License): "This project is licensed under the terms of the CC-BY 4.0 open source license. Please see our documentation for the full terms." [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** CC-BY 4.0 (jak osv-ghsa). Nota: Jak osv-ghsa.

**(6) Limity i grzeczność:** git/GitHub: limity API 60/h anonimowo; klonowanie 3,6 GB jest nieekonomiczne.

**(7) Żądania warunkowe:** API GitHub: ETag; git: protokol przyrostowy.

**(8) Redystrybucja:** Tak, z atrybucja.

**(9) Uwagi:** Verdykt 'no' dotyczy pobierania repo: GHSA sa juz w OSV (zrzuty per ekosystem), zawsze swiezsze i mniejsze. Relacja: OSV importuje GHSA 1:1 (id GHSA-xxxx-xxxx-xxxx, wzbogacone o purl/zakresy). W rekordach GHSA: database_specific.github_reviewed, cwe_ids, severity (CVSS).

Źródła: https://github.com/github/advisory-database, https://google.github.io/osv.dev/data/

## cert-pl-hole: CERT Polska: Lista Ostrzezen przed niebezpiecznymi stronami (hole.cert.pl v2)

**Werdykt: UŻYWAĆ OPCJONALNIE.** Wydawca: NASK-PIB / CERT Polska (CSIRT NASK). Strona: https://cert.pl/en/warning-list/

**(1) Adresy pobierania**

Hurtowe:
- https://hole.cert.pl/domains/v2/domains.txt (2,7 MB)
- https://hole.cert.pl/domains/v2/domains.json (22,8 MB)
- https://hole.cert.pl/domains/v2/domains.csv (7,2 MB)
- https://hole.cert.pl/domains/v2/domains.xml (20,3 MB)
- https://hole.cert.pl/domains/v2/domains_hosts.txt
- https://hole.cert.pl/domains/v2/domains_adblock.txt
- https://hole.cert.pl/domains/v2/domains_rpz.db
- https://hole.cert.pl/domains/v2/domains_ublock.txt
- https://hole.cert.pl/domains/v2/domains_mikrotik.rsc

Przyrostowe / pomocnicze:
- https://hole.cert.pl/domains/v2/actions_2026.log (32,5 MB)
- https://hole-api.cert.pl (push callback; wymaga rejestracji)

**(2) Format i schemat:** JSON [{RegisterPositionId, DomainAddress, InsertDate, DeleteDate}]; TXT: jedna domena na linie; XML ze schematem https://hole.cert.pl/schema/schema-domains.xsd

**(3) Rozmiar i częstotliwość:** 2.7 MB (2692422 B w polu approxSizeBytes). na biezaco (pliki odswiezane co kilka minut; Last-Modified 2026-12-02 03:10-03:20 UTC); v1 wycofane 2025-06-01

**(4) Licencja / warunki:** Polityka wykorzystania danych CERT Polska (dowolny cel, takze komercyjny) (URL: https://cert.pl/en/warning-list/)

> "Data usage policy: The Warning List may be used by any user for any purpose, including commercial purposes, without any representation or warranty as to its completeness, accuracy or the malicious nature of the domains included in the List." ; "Attribution of the data source is not required. Where the source is identified, such attribution must not imply any cooperation, partnership, endorsement, certification or support by NASK-PIB or the CERT Polska team in respect of the user or the user's activities, products, services or tools." [PEWNE, przeczytane na cert.pl/en/warning-list/]

**(5) Atrybucja / obowiązkowa nota:** Niewymagana; jesli podajemy, bez sugerowania wspolpracy/poparcia. Nota: Nie uzywac nazw/logo NASK-PIB ani CERT Polska w sposob wprowadzajacy w blad. Zastrzezenie: brak gwarancji kompletnosci/trafnosci, uzycie na wlasne ryzyko.

**(6) Limity i grzeczność:** Brak opublikowanego; wlasny User-Agent; pobierac nie czesciej niz co kilka minut-godzin; do sledzenia zmian: actions_<rok>.log lub push API.

**(7) Żądania warunkowe:** TAK [PEWNE, curl]: ETag '"6b0f8e66-291546"' i Last-Modified; If-None-Match -> 304; If-Modified-Since -> 304.

**(8) Redystrybucja:** Tak, bez wymogu atrybucji (z zastrzezeniem znaków).

**(9) Uwagi:** Zrodlo wyjatkowe: polska instytucja (NASK-PIB = producent bazy w UE: sui generis jest w tym przypadku potencjalnie realne, ale polityka wprost zezwala na uzycie). Ale dotyczy domen phishingowych dla polskich uzytkownikow, nie podatnosci pakietow: przydatne w Czujce tylko do kontroli domen/URL (np. rejestry, linki) po wlaczeniu. Czujka jako CNA CERT Polska: CVE wystawione przez CERT-PL siedza w cvelistV5 (assigner), brak osobnego zrodla. Nie znaleziono publicznego, udokumentowanego API moje.cert.pl (NIEZWERYFIKOWANE) - patrz wpis cert-pl-moje.

Źródła: https://cert.pl/en/warning-list/, https://hole.cert.pl/domains/v2/, https://cert.pl/uploads/2023/08/hole-v2-rfc/certpl_lista_ostrzezen_api_v2_rfc.pdf

## cert-pl-moje: CERT Polska: moje.cert.pl (API/dane)

**Werdykt: NIE UŻYWAĆ.** Wydawca: NASK-PIB / CERT Polska. Strona: https://moje.cert.pl/

**(1) Adresy pobierania**

Hurtowe: brak / patrz uwagi

**(2) Format i schemat:** NIEZWERYFIKOWANE (nie znaleziono dokumentacji API ani warunkow)

**(3) Rozmiar i częstotliwość:** n/d (0 B w polu approxSizeBytes). NIEZWERYFIKOWANE

**(4) Licencja / warunki:** NIEZWERYFIKOWANE (URL: https://moje.cert.pl/)

> Nie znaleziono tekstu warunkow ani dokumentacji API w dostepnych zrodlach (strona glowna odpowiada 200; api.moje.cert.pl zwrocilo blad polaczenia).

**(5) Atrybucja / obowiązkowa nota:** N/D Nota: N/D

**(6) Limity i grzeczność:** N/D

**(7) Żądania warunkowe:** N/D

**(8) Redystrybucja:** NIEZNANE

**(9) Uwagi:** Serwis jest nastawiony na powiadomienia o zagrozeniach dla kont/domen uzytkownika (sprawdzenie per domena/adres), czyli zapytania z danymi uzytkownika: sprzeczne z zasada Czujki. Nie dotyczy bazy podatnosci pakietow.

Źródła: https://moje.cert.pl/

## deps-dev: deps.dev (Google Open Source Insights)

**Werdykt: NIE UŻYWAĆ.** Wydawca: Google. Strona: https://deps.dev

**(1) Adresy pobierania**

Hurtowe:
- BigQuery: bigquery-public-data.deps_dev_v1 (wymaga konta GCP)

Przyrostowe / pomocnicze:
- https://api.deps.dev/v3/systems/<ECOSYSTEM>/packages/<pakiet>
- https://api.deps.dev/v3/systems/<ECOSYSTEM>/packages/<pakiet>/versions/<wersja>

**(2) Format i schemat:** JSON REST (packageKey, versions[{versionKey, publishedAt, isDefault, isDeprecated, ...}]; wersja: licenses, advisoryKeys[{id:GHSA-..}], links, slsaProvenances, attestations, registries, relatedProjects[{projectKey, relationType}])

**(3) Rozmiar i częstotliwość:** n/d (0 B w polu approxSizeBytes). ciagle

**(4) Licencja / warunki:** Dane generowane: CC-BY 4.0; API: Google API Terms of Service (URL: https://github.com/google/deps.dev)

> README repo google/deps.dev: "As well as aggregating data, deps.dev generates additional data, including resolved dependencies, advisory statistics, associations between entities, etc. This generated data is available under a CC-BY 4.0 license." ; "Use of the deps.dev API is subject to the Google API Terms of Service. Clients are expressly permitted to cache data served by the API." [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** CC-BY 4.0 dla danych wygenerowanych przez deps.dev; dane agregowane (GitHub, GitLab, OSV, Scorecard...) maja licencje zrodel ('please consult their documentation'). Nota: Atrybucja deps.dev (Google).

**(6) Limity i grzeczność:** API publiczne bez klucza; limity nieopublikowane w przeczytanych zrodlach (NIEZWERYFIKOWANE).

**(7) Żądania warunkowe:** NIE zbadano (API JSON, bez ETag w HEAD 200).

**(8) Redystrybucja:** Cache dozwolony wprost; dalsza redystrybucja: CC-BY 4.0 dla danych generowanych.

**(9) Uwagi:** Pytanie 'czy paczka istnieje, ile ma lat (publishedAt), kto utrzymuje (relatedProjects)': tak, ale TYLKO przez zapytania sieciowe o konkretna paczke (api.deps.dev), co lamie zasade Czujki 'zadne zapytanie o paczke nie opuszcza komputera'. Hurtowo offline: wylacznie BigQuery (konto GCP, koszty skanow). Rekomendacja: wlasny, lokalny sygnal 'wiek paczki' z danych rejestrow opcjonalnie; deps.dev tylko jako jawny tryb online opt-in z ostrzezeniem.

Źródła: https://github.com/google/deps.dev, https://docs.deps.dev/api/v3/, https://docs.deps.dev/bigquery/

## openssf-scorecard: OpenSSF Scorecard (REST API)

**Werdykt: NIE UŻYWAĆ.** Wydawca: OpenSSF. Strona: https://scorecard.dev

**(1) Adresy pobierania**

Hurtowe: brak / patrz uwagi

Przyrostowe / pomocnicze:
- https://api.securityscorecards.dev/projects/github.com/<org>/<repo>

**(2) Format i schemat:** JSON {date,repo,scorecard,score,checks[]}

**(3) Rozmiar i częstotliwość:** n/d (0 B w polu approxSizeBytes). cotygodniowe skanowanie (>1,3 mln repozytoriow)

**(4) Licencja / warunki:** CDLA Permissive 2.0 (dane z REST API) (URL: https://cdla.dev/permissive-2-0)

> README ossf/scorecard: "Data provided by the REST API is licensed under the CDLA Permissive 2.0." ; "The BigQuery public dataset is no longer available" [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** CDLA-Permissive-2.0: zachowac licencje przy udostepnianiu danych. Nota: Zachowac tekst CDLA-Permissive-2.0 przy redystrybucji.

**(6) Limity i grzeczność:** Nieopublikowany; cache CDN (Fastly).

**(7) Żądania warunkowe:** Nie zbadano.

**(8) Redystrybucja:** Tak (CDLA-Permissive-2.0).

**(9) Uwagi:** BigQuery wycofany, wiec brak hurtowego dumpu: tylko zapytania per repo (ujawnia nazwy repozytoriow). Wynik 'ile ocen/wynik 8.7 dla ossf/scorecard' potwierdzony curl. Nie spelnia wymogu offline.

Źródła: https://github.com/ossf/scorecard, https://api.securityscorecards.dev

## mitre-cwe: MITRE CWE (lista slabosci)

**Werdykt: UŻYWAĆ DOMYŚLNIE.** Wydawca: The MITRE Corporation. Strona: https://cwe.mitre.org

**(1) Adresy pobierania**

Hurtowe:
- https://cwe.mitre.org/data/xml/cwec_latest.xml.zip (2,1 MB)
- https://cwe.mitre.org/data/csv/1000.csv.zip (0,64 MB; widok Research Concepts)
- https://cwe.mitre.org/data/csv/699.csv.zip (widok Software Development, nie sprawdzano rozmiaru)

**(2) Format i schemat:** XML (schemat CWE) w ZIP; CSV w ZIP (CWE-ID, Name, Weakness Abstraction, Status, Description, ...)

**(3) Rozmiar i częstotliwość:** 2.1 MB (2119263 B w polu approxSizeBytes). kilka razy w roku (cwec_latest.xml.zip Last-Modified 2026-10-27; 1000.csv.zip 2026-10-29)

**(4) Licencja / warunki:** CWE Terms of Use (licencja MITRE, uzycie komercyjne dozwolone) (URL: https://cwe.mitre.org/about/termsofuse.html)

> "CWE is free to use by any organization or individual for any research, development, and/or commercial purposes, per these CWE Terms of Use. Accordingly, The MITRE Corporation hereby grants you a non-exclusive, royalty-free license to use CWE for research, development, and commercial purposes. Any copy you make for such purposes is authorized on the condition that you reproduce MITRE's copyright designation and this license in any such copy. CWE is a trademark of The MITRE Corporation." [PEWNE, pobrano strone]

**(5) Atrybucja / obowiązkowa nota:** Zachowac copyright MITRE i licencje w kopiach. Nota: Nota 'CWE is a trademark of The MITRE Corporation' + copyright MITRE + tekst licencji.

**(6) Limity i grzeczność:** Brak; statyczny plik.

**(7) Żądania warunkowe:** CZESCIOWO [PEWNE, curl]: If-Modified-Since -> 304; ETag brak.

**(8) Redystrybucja:** Tak, z zachowaniem noty (licencja pozwala na kopie).

**(9) Uwagi:** Do nazw CWE (CWE-79 itd.) w UI; pole cwes w KEV i CWE ids w GHSA/NVD. Strona stan 'Page Last Updated: July 20, 2023'. Wystarczy CSV 1000 (0,64 MB) lub XML.

Źródła: https://cwe.mitre.org/about/termsofuse.html, https://cwe.mitre.org/data/downloads.html

## mitre-capec: MITRE CAPEC (wzorce atakow)

**Werdykt: UŻYWAĆ OPCJONALNIE.** Wydawca: The MITRE Corporation. Strona: https://capec.mitre.org

**(1) Adresy pobierania**

Hurtowe:
- https://capec.mitre.org/data/xml/capec_latest.xml (3,85 MB)

**(2) Format i schemat:** XML

**(3) Rozmiar i częstotliwość:** 3.8 MB (3849998 B w polu approxSizeBytes). rzadko (HEAD: Last-Modified 2023-01-24 - mozliwe, ze plik nie jest swiezy lub to artefakt CDN; NIEZWERYFIKOWANE)

**(4) Licencja / warunki:** CAPEC Terms of Use (licencja MITRE, analogiczna do CWE) (URL: https://capec.mitre.org/about/termsofuse.html)

> Strony ToU CAPEC nie czytano wprost (wyszukiwarka wskazala adres; analogicznie do CWE) - NIEZWERYFIKOWANE.

**(5) Atrybucja / obowiązkowa nota:** Jak CWE (zachowac copyright MITRE). Nota: Jak CWE.

**(6) Limity i grzeczność:** Brak.

**(7) Żądania warunkowe:** Czesciowo (Last-Modified).

**(8) Redystrybucja:** Zapewne jak CWE - NIEZWERYFIKOWANE.

**(9) Uwagi:** Mala wartosc dla dopasowania; tylko dla opisow ataku. Nie wlaczac bez przeczytania ToU.

Źródła: https://capec.mitre.org/about/termsofuse.html

## redhat-csaf-vex: Red Hat CSAF/VEX advisories (natywne)

**Werdykt: UŻYWAĆ OPCJONALNIE.** Wydawca: Red Hat, Inc.. Strona: https://security.access.redhat.com/data

**(1) Adresy pobierania**

Hurtowe:
- https://security.access.redhat.com/data/csaf/v2/advisories/csaf_advisories_2026-11-29.tar.zst (133 MB; nazwa z archive_latest.txt)

Przyrostowe / pomocnicze:
- https://security.access.redhat.com/data/csaf/v2/advisories/changes.csv
- https://security.access.redhat.com/data/csaf/v2/vex/changes.csv

**(2) Format i schemat:** CSAF 2.0 JSON, archiwum tar.zst; changes.csv

**(3) Rozmiar i częstotliwość:** 133.4 MB (133427418 B w polu approxSizeBytes). codziennie (changes.csv Last-Modified 2026-12-02 02:08; vex 03:20)

**(4) Licencja / warunki:** CC-BY 4.0 (URL: https://security.access.redhat.com/data)

> "The data resources linked on this page as well as their alternative representations available through the Security Data API are licensed under the Creative Commons Attribution 4.0 International License. If you distribute this content or a modified version of it, you must provide attribution to Red Hat and provide a link to the original." [PEWNE]

**(5) Atrybucja / obowiązkowa nota:** Red Hat + link do oryginalu. Nota: Atrybucja Red Hat i link.

**(6) Limity i grzeczność:** Nieopublikowany.

**(7) Żądania warunkowe:** TAK: changes.csv ma ETag (W/) i Last-Modified; archiwum: ETag.

**(8) Redystrybucja:** Tak, z atrybucja.

**(9) Uwagi:** Wersja OSV (30 MB) wystarcza; natywne CSAF potrzebne tylko dla statusow VEX per produkt RHEL.

Źródła: https://security.access.redhat.com/data

## msrc-csaf: Microsoft MSRC (CVRF API 3.0 / CSAF)

**Werdykt: NIE UŻYWAĆ.** Wydawca: Microsoft. Strona: https://msrc.microsoft.com

**(1) Adresy pobierania**

Hurtowe:
- https://api.msrc.microsoft.com/cvrf/v3.0/updates (HEAD 405; wymaga GET)

**(2) Format i schemat:** CVRF JSON/XML; CSAF (provider-metadata.json pod adresem z security.txt - adres https://msrc.microsoft.com/csaf/provider-metadata.json zwrocil 404 w tescie)

**(3) Rozmiar i częstotliwość:** n/d (0 B w polu approxSizeBytes). miesieczny Patch Tuesday + dodatki

**(4) Licencja / warunki:** NIEZWERYFIKOWANE (URL: https://msrc.microsoft.com)

> Nie znaleziono strony warunkow uzycia API (wyszukiwarka). Blog MSRC: usunieto wymog klucza dla CVRF API.

**(5) Atrybucja / obowiązkowa nota:** N/D Nota: N/D

**(6) Limity i grzeczność:** Nieopublikowany liczbowo; komunikat 'Too many follow-up requests: 21' wymienia przekroczenie limitu (blog MSRC, WTORNE).

**(7) Żądania warunkowe:** NIEZWERYFIKOWANE

**(8) Redystrybucja:** NIEZNANE

**(9) Uwagi:** Dla Windows/Office i tak wystarczaja CVE w cvelistV5 + NVD + KEV. Bez zbadanych warunkow: nie uzywac.

Źródła: https://msrc.microsoft.com/blog/2024/07/announcing-the-cvrf-api-3.0-upgrade

## vulncheck-kev: VulnCheck Community KEV

**Werdykt: UŻYWAĆ OPCJONALNIE.** Wydawca: VulnCheck. Strona: https://vulncheck.com/kev

**(1) Adresy pobierania**

Hurtowe:
- https://api.vulncheck.com/v3/index/vulncheck-kev (wymaga klucza; HEAD zwrocil 401)

**(2) Format i schemat:** JSON (schemat: docs.vulncheck.com/community/vulncheck-kev/schema)

**(3) Rozmiar i częstotliwość:** n/d (0 B w polu approxSizeBytes). na biezaco (NIEZWERYFIKOWANE rozklad)

**(4) Licencja / warunki:** VulnCheck Community: wolne z wymogiem prominentnej atrybucji (URL: https://docs.vulncheck.com/community/vulncheck-kev/attribution)

> Strona attribution: using VulnCheck KEV "requires prominent attribution to VulnCheck"; "other than this requirement, no additional costs are required"; data must be "labeled as VulnCheck Known Exploited Vulnerabilities or VulnCheck KEV" (parafraza i cytaty z odpowiedzi narzedzia; WTORNE co do doslownosci, tresc strony odczytana przez WebFetch).

**(5) Atrybucja / obowiązkowa nota:** Prominentna atrybucja 'VulnCheck KEV'; szczegoly: community@vulncheck.com. Nota: Etykieta 'VulnCheck Known Exploited Vulnerabilities / VulnCheck KEV'.

**(6) Limity i grzeczność:** Klucz API wymagany (darmowy, konto); limity NIEZWERYFIKOWANE.

**(7) Żądania warunkowe:** NIEZWERYFIKOWANE

**(8) Redystrybucja:** Niejasne (brak jawnego zapisu o lustrze).

**(9) Uwagi:** Wymaga wlasnego klucza uzytkownika (nie wbudowywac wspolnego). Duplikuje w duzej czesci CISA KEV; dodaje wiecej CVE. Wlaczyc opcjonalnie po podaniu klucza.

Źródła: https://docs.vulncheck.com/community/vulncheck-kev/attribution, https://vulncheck.com/kev

## debian-security-tracker: Debian Security Tracker JSON (natywny)

**Werdykt: NIE UŻYWAĆ.** Wydawca: Debian Security Team. Strona: https://security-tracker.debian.org

**(1) Adresy pobierania**

Hurtowe:
- https://security-tracker.debian.org/tracker/data/json (95,5 MB)

**(2) Format i schemat:** JSON (pakiet -> CVE -> releases -> status/fixed_version)

**(3) Rozmiar i częstotliwość:** 95.5 MB (95474776 B w polu approxSizeBytes). co kilkanascie minut-godzin (Last-Modified 2026-12-02 03:11:28 GMT)

**(4) Licencja / warunki:** NIEZWERYFIKOWANE (URL: https://security-tracker.debian.org/)

> "Everything in the Debian Security Tracker is publicly available" (strona trackera; WTORNE z wyszukiwarki) - to nie jest licencja.

**(5) Atrybucja / obowiązkowa nota:** N/D Nota: N/D

**(6) Limity i grzeczność:** Nieopublikowany.

**(7) Żądania warunkowe:** CZESCIOWO [PEWNE, curl]: If-Modified-Since -> 304; ETag brak.

**(8) Redystrybucja:** NIEZNANE

**(9) Uwagi:** Zamiast tego: OSV Debian (88 MB) - ta sama niepewnosc licencyjna, patrz osv-debian. Plik 95 MB > 30 MB: tylko HEAD.

Źródła: https://security-tracker.debian.org/, https://osv.dev/blog/posts/supporting-debian-security-tracker-data

## shadowserver-docker-scout: Shadowserver, Docker Scout i inne niezbadane

**Werdykt: NIE UŻYWAĆ.** Wydawca: n/d. Strona: n/d

**(1) Adresy pobierania**

Hurtowe: brak / patrz uwagi

**(2) Format i schemat:** n/d

**(3) Rozmiar i częstotliwość:** n/d (0 B w polu approxSizeBytes). 

**(4) Licencja / warunki:** NIEZWERYFIKOWANE (URL: n/d)

> Nie badano w tym przebiegu (poza zakresem budzetu).

**(5) Atrybucja / obowiązkowa nota:** N/D Nota: N/D

**(6) Limity i grzeczność:** N/D

**(7) Żądania warunkowe:** N/D

**(8) Redystrybucja:** NIEZNANE

**(9) Uwagi:** Shadowserver to raporty o ekspozycji (nie baza podatnosci pakietow); Docker Scout nie ma publicznego hurtowego feedu (advisories Docker Hardened Images sa w OSV: patrz osv-vendor-permissive). Ubuntu OVAL pod https://ubuntu.com/security/notices/oval zwrocilo 404.

Źródła: n/d

---

# Nota prawna (poglądowa, nie opinia prawna)

**Prawo sui generis do baz danych (UE).** Dyrektywa 96/9/WE (11.03.1996) daje producentowi bazy, który poniósł istotny nakład, prawo zakazania „pobierania” (extraction) i „wtórnego wykorzystania” (re-utilisation) całości lub istotnej części zawartości bazy, a także systematycznego pobierania części nieistotnej, jeśli to narusza normalne korzystanie z bazy. W Polsce wdraża ją ustawa z 27 lipca 2001 r. o ochronie baz danych (Dz.U. 2001 nr 128 poz. 1402, tekst jednolity ogłoszony m.in. obwieszczeniem w Dz.U. 2024 poz. 1769 – wskazanie z wyszukiwarki, WTÓRNE). Poniższe cytaty pochodzą z tekstu ustawy odczytanego z eli.gov.pl (wersja pierwotna; należy zweryfikować z tekstem jednolitym po nowelizacji z 2024 r.):

- Art. 6: „Producentowi bazy danych przysługuje wyłączne i zbywalne prawo pobierania danych i wtórnego ich wykorzystania w całości lub w istotnej części, co do jakości lub ilości.”
- Art. 7 ust. 1: producent bazy udostępnionej publicznie „nie może zabronić użytkownikowi korzystającemu zgodnie z prawem z takiej bazy danych, pobierania lub wtórnego wykorzystania w jakimkolwiek celu nieistotnej, co do jakości lub ilości, części jej zawartości”.
- Art. 8 ust. 1: wolno korzystać z istotnej części rozpowszechnionej bazy m.in. „do własnego użytku osobistego, ale tylko z zawartości nieelektronicznej bazy danych”, „w charakterze ilustracji, w celach dydaktycznych lub badawczych, ze wskazaniem źródła, jeżeli takie korzystanie jest uzasadnione niekomercyjnym celem”, „do celów bezpieczeństwa wewnętrznego, postępowania sądowego lub administracyjnego”. Art. 8 ust. 2: „Nie jest dozwolone powtarzające się i systematyczne pobieranie lub wtórne wykorzystanie sprzeczne z normalnym korzystaniem i powodujące nieusprawiedliwione naruszenie słusznych interesów producenta.”
- Art. 10: ochrona trwa 15 lat od sporządzenia (liczone od roku po ukończeniu), a istotna zmiana zawartości (uzupełnienie, zmiana, usunięcie części z nowym istotnym nakładem) liczy się odrębnie, więc stale aktualizowane bazy są w praktyce chronione bez końca.
- Art. 12 ust. 1: „Kto w celu osiągnięcia korzyści majątkowych, bez uprawnienia lub wbrew jego warunkom, pobiera dane lub wtórnie wykorzystuje w całości lub w istotnej, co do jakości lub ilości, części bazy danych, podlega karze grzywny.” (wykroczenie, art. 12 ust. 2). Art. 11: roszczenia cywilne (zaniechanie, wydanie korzyści, naprawienie szkody).
- Art. 5: ochrona przysługuje m.in. producentowi będącemu obywatelem RP/UE albo osobą prawną z siedzibą i zakładem głównym w UE (oraz wg umów międzynarodowych).

**Co z tego wynika dla Czujki:**

1. Pobranie **całej** bazy na dysk i dopasowywanie lokalnie to dokładnie „pobranie w całości” w rozumieniu art. 6 – legalne **tylko** na podstawie zgody producenta (licencja/warunki) albo wyjątku. Wyjątek z art. 8 ust. 1 pkt 2 (badawczy, niekomercyjny, ze wskazaniem źródła) i pkt 3 (bezpieczeństwo wewnętrzne) jest wąski i nie pokrywa programu udostępnianego publicznie; art. 8 ust. 2 wyklucza powtarzające się, systematyczne pobieranie sprzeczne z normalnym korzystaniem. Dlatego wybór źródeł z **jawną licencją** (CC0, CC-BY, Apache, MIT, domena publiczna) jest nie tylko wygodą, ale podstawą legalności.
2. Licencje Creative Commons 4.0 obejmują wprost prawa sui generis („Sui Generis Database Rights… Directive 96/9/EC”, sekcja 4: prawo do „extract, reuse, reproduce, and Share all or a substantial portion of the contents of the database” – PEWNE, przeczytano licencję GHSA). CC0 je zrzeka. Zatem źródła z CC0/CC-BY/CC-BY-SA mają pokryte także prawo bazodanowe.
3. Większość źródeł jest amerykańska (NIST, CISA, MITRE, GitHub, Google, Red Hat); prawo sui generis przysługuje producentowi z UE (lub wg umów), więc poza licencją ryzyko jest tam mniejsze, ale **nie należy na tym opierać** (kontrakt, prawa autorskie do opisów, regulaminy). Źródła **europejskie**: ENISA (EUVD), NASK/CERT Polska, ewentualnie europejskie fundacje; tu sui generis może zachodzić, więc potrzebna jest wyraźna zgoda: CERT Polska ją daje wprost (dowolny cel, także komercyjny); ENISA daje ogólną zgodę na powielanie materiałów strony ze wskazaniem źródła, ale dla API EUVD należy uzyskać pisemne potwierdzenie.
4. Zachowanie grzeczne (art. 8 ust. 2): rzadkie, warunkowe pobieranie (ETag / If-Modified-Since), własny User-Agent, brak równoległego zalewania; pobieranie pełnych zrzutów tylko przy zmianie. Tam, gdzie źródło udostępnia hurtowy zrzut (OSV GCS, feedy NVD, release'y CVE), to jest zamierzony kanał i nie wymaga obchodzenia API.
5. Rządowe lustro (redystrybucja): wymaga zachowania atrybucji per źródło, noty CVE/CWE, share-alike dla CC-BY-SA, wykluczenia CC-BY-NC-ND (Chainguard/Wolfi) i źródeł o niejasnej licencji. Rekomendowane: biała lista prefiksów ID → licencja w kodzie i testy, że lustro nie zawiera ID spoza białej listy.

Źródła prawne: https://eli.gov.pl/api/acts/DU/2001/1402/text.html (tekst ustawy, PEWNE), https://europa.eu/youreurope/business/running-business/intellectual-property/database-protection/index_pl.htm (WTÓRNE), tekst dyrektywy 96/9/WE nie był czytany bezpośrednio (NIEZWERYFIKOWANE; zgodność z opisem Komisji Europejskiej i polską ustawą).

# Luki i rzeczy do dopytania

- Pisemne potwierdzenia: Google/OSV (jedna licencja agregatu i status wzbogaconych rekordów), Debian Security Team (licencja danych), ENISA (licencja EUVD/API), FIRST (forma atrybucji EPSS, redystrybucja), MITRE (dokładny copyright designation CVE).
- Nie zbadano: dokładne ToU CAPEC; licencje SUSE/openSUSE/Mageia/openEuler/TuxCare/Echo/Root/MinimOS; Microsoft MSRC (warunki), Shadowserver, Docker Scout; limity deps.dev; test 304 dla zasobów release GitHub i nvdcpematch; dokładna nota prawna z dyrektywy 96/9/WE.
- API moje.cert.pl: nie znaleziono publicznej dokumentacji; Lista Ostrzeżeń (hole.cert.pl) to jedyne potwierdzone, maszynowo czytelne i jawnie licencjonowane źródło CERT Polska (domeny phishingowe, nie podatności pakietów). CVE wydawane przez CERT Polska jako CNA są w CVE List V5.
- Statut: tekst ustawy czytano w wersji pierwotnej z ELI; porównać z tekstem jednolitym (Dz.U. 2024 poz. 1769) pod kątem zmian z 2024 r. (implementacja dyrektywy 2019/790, wyjątki TDM).
