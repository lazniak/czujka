# Wydajność zapytań silnika (migracja 2)

Data: 2026-12-02. Baza: kopia prawdziwej bazy demona (`czujka.db`, 1,19 GB, ok. 250 tys. wpisów OSV) w katalogu tymczasowym. Oryginał tylko czytany (kopia przez `VACUUM INTO` z połączenia read-only), kopie usunięte po pomiarach.

Cel: każde zapytanie panelu i MCP do silnika poniżej 300 ms, nic w demonie nie blokuje pętli zdarzeń dłużej niż ok. 300 ms.

Skrypt: `bun test/engine/bench-real.ts <kopia.db> [--out wynik.json] [--no-matrix] [--no-integrity]`, porównanie `--compare przed.json po.json`. Baza w schemacie 1 jest mierzona kodem 0.1 („przed”); baza w schemacie 1 uruchomiona z nowym kodem przechodzi migrację i budowę pomocników (mierzone), potem pomiar „po”. Każde zapytanie dwa razy (pierwsze, drugie).

## Siedem pomiarów z zadania

Pomiary użytkownika na działającym demonie (przed zmianą, kod 0.1 bez limitu liczenia): `eco=npm&severity=critical` 12,4 s, `sort=epss` 3,5 s, `malicious=true` 1,7 s, `kev=true` 0,29 s, pierwsze `/stats` ok. 6,5 s, `db.integrity` 38 s, `canary.malicious` 18 s. Kolumna „Przed” niżej to kod 0.1 na kopii po `VACUUM` (mniejsze liczby niż na żywej bazie: świeży plik, ciepły cache, liczenie zatrzymane na 10 000).

| Zapytanie | Przed (ms, 1./2.) | Po (ms, 1./2.) | Uwagi po |
|---|---:|---:|---|
| search ecosystem=npm severity=critical limit=20 | 3774 / 3272 | 16 / 8 | wynik 10000 totalCapped |
| search sort=epss limit=20 | 948 / 910 | 5 / 3 | wynik 10000 totalCapped |
| search malicious=true limit=20 | 108 / 32 | 6 / 6 | wynik 10000 totalCapped |
| search kev=true limit=20 | 113 / 112 | 61 / 47 | wynik 182 |
| stats (first, no stored result) | 3420 / 3318 | 140 / 135 | pending=true; whole computation 530 ms in steps |
| stats (stored result) | 3420 / 3318 | 0 / 0 |  |
| selfcheck db.integrity (integrity_check) | 19498 / 19498 | 30 / 30 | event loop blocked max 30 ms; child process wall 15129 ms; {"status":"pass","data":{"mode":"full","ms":14545,"where":"child"}} |
| selfcheck db.integrity (quick_check) | 19498 / 19498 | 10 / 10 | event loop blocked max 10 ms; child process wall 9103 ms; {"status":"pass","data":{"mode":"quick","ms":8531,"where":"child"}} |
| selfcheck canary.malicious | 6393 / 6914 | 10 / 5 | {"status":"pass","data":{"advisory":"MAL-2026-20954","ecosystem":"npm"}} |

## Pozostałe zapytania

| Zapytanie | Przed (ms, 1./2.) | Po (ms, 1./2.) | Uwagi po |
|---|---:|---:|---|
| search default (no filters) | 19 / 14 | 8 / 6 | wynik 10000 totalCapped |
| search offset=5000 limit=50 | 19 / 19 | 51 / 50 | wynik 10000 totalCapped |
| search sort=published asc | 61 / 65 | 37 / 38 | wynik 10000 totalCapped |
| search sort=published desc | 8 / 7 | 4 / 4 | wynik 10000 totalCapped |
| search sort=modified asc | 93 / 89 | 37 / 37 | wynik 10000 totalCapped |
| search sort=modified desc | 7 / 6 | 3 / 3 | wynik 10000 totalCapped |
| search sort=severity asc | 1158 / 1181 | 37 / 38 | wynik 10000 totalCapped |
| search sort=severity desc | 1252 / 1280 | 4 / 4 | wynik 10000 totalCapped |
| search sort=epss asc | 868 / 915 | 1 / 1 | wynik 10000 totalCapped |
| search sort=epss desc | 850 / 929 | 3 / 3 | wynik 10000 totalCapped |
| search q=injection | 1037 / 903 | 40 / 29 | wynik 5701 |
| search q=code | 8620 / 7949 | 30 / 25 | wynik 10000 totalCapped,rankApprox |
| search q=malicious | 7973 / 8146 | 29 / 23 | wynik 10000 totalCapped,rankApprox,partial |
| search q=deseriali* | 278 / 234 | 13 / 10 | wynik 1325 |
| search q=lodash | 32 / 22 | 4 / 3 | wynik 85 |
| search q=CVE-2021-44228 | 16 / 12 | 5 / 4 | wynik 8 |
| search q=GHSA-jfh8-c2jp-5v3q | 10 / 10 | 3 / 2 | wynik 4 |
| search q="remote code execution" | 707 / 561 | 52 / 48 | wynik 2979 |
| search q=sql injection | 272 / 237 | 13 / 11 | wynik 1136 |
| search q=prototype pollution | 134 / 118 | 8 / 7 | wynik 644 |
| search q=code sort=published | 8988 / 7990 | 26 / 24 | wynik 10000 totalCapped,partial |
| search q=code malicious=false | 7353 / 9208 | 26 / 27 | wynik 3429 totalCapped,totalApprox,rankApprox,partial |
| search q=code ecosystem=Pub | 14828 / 14278 | 76 / 74 | wynik 3 rankApprox |
| search q=code severity=low sort=epss | 6120 / 5291 | 68 / 66 | wynik 255 totalApprox,partial |
| search q=injection ecosystem=npm sort=severity | 1105 / 1366 | 28 / 25 | wynik 1556 |
| search q=injection kev=true | 529 / 251 | 28 / 27 | wynik 28 |
| search package=lodash (no ecosystem) | 739 / 713 | 75 / 75 | wynik 10 |
| search ecosystem=npm package=lodash | 7 / 7 | 76 / 75 | wynik 10 |
| search affectsMe=true | 64 / 53 | 149 / 140 | wynik 221 |
| overview | 21 / 4 | 13 / 2 |  |
| listFindings default | 11 / 9 | 5 / 4 | wynik 193 |
| listFindings status=open priority=P1,P2 sort=due | 7 / 10 | 3 / 3 | wynik 34 |
| listFindings q=lodash | 36 / 34 | 15 / 14 | wynik 4 |
| listFindings project + q=injection | 34 / 43 | 16 / 17 | wynik 23 |
| packageHistory npm lodash | 9 / 5 | 3 / 2 | wynik 10 |
| packageHistory npm openclaw (760 rows) | 311 / 260 | 133 / 130 | wynik 760 |
| getAdvisory CVE-2021-44228 (alias) | 3 / 1 | 3 / 2 | wynik GHSA-jfh8-c2jp-5v3q |
| getAdvisory GHSA-jfh8-c2jp-5v3q | 1 / 1 | 1 / 1 | wynik GHSA-jfh8-c2jp-5v3q |
| checkPackages 500 | 1166 / 731 | 918 / 851 | wynik 500 |
| rematch project with 1000 components | 1162 / 1311 | 1452 / 1366 | wynik 0 |
| feed update: background rematch of all projects (max loop lag) | – | 53 / 53 | wall 3838 ms |

`checkPackages` 500 pakietów naraz (maksymalna partia) i synchroniczne `rematch()` projektu z 1000 komponentów przekraczają 300 ms: patrz „Czego nie dało się zejść poniżej 300 ms”.

## Każdy filtr sam i w parach (z sortowaniami)

17 filtrów, każdy z 4 sortowaniami, i wszystkie 136 par z sortowaniem domyślnym i po EPSS (limit 20). Najwolniej przed: 32131 ms, po: 165 ms.

| Zapytanie | Przed (ms, 1./2.) | Po (ms, 1./2.) | Uwagi po |
|---|---:|---:|---|
| search [eco=npm] sort=default | 146 / 135 | 8 / 10 | wynik 10000 totalCapped |
| search [eco=npm] sort=published asc | 1273 / 1436 | 52 / 47 | wynik 10000 totalCapped |
| search [eco=npm] sort=severity | 2390 / 2251 | 9 / 9 | wynik 10000 totalCapped |
| search [eco=npm] sort=epss | 2086 / 2032 | 10 / 10 | wynik 10000 totalCapped |
| search [eco=Pub] sort=default | 2985 / 2670 | 52 / 58 | wynik 14 |
| search [eco=Pub] sort=published asc | 3671 / 2819 | 56 / 52 | wynik 14 |
| search [eco=Pub] sort=severity | 3338 / 2807 | 55 / 54 | wynik 14 |
| search [eco=Pub] sort=epss | 2624 / 2557 | 53 / 54 | wynik 14 |
| search [sev=critical] sort=default | 2904 / 2407 | 6 / 6 | wynik 10000 totalCapped |
| search [sev=critical] sort=published asc | 2699 / 2420 | 44 / 46 | wynik 10000 totalCapped |
| search [sev=critical] sort=severity | 2282 / 2001 | 9 / 8 | wynik 10000 totalCapped |
| search [sev=critical] sort=epss | 489 / 486 | 8 / 7 | wynik 10000 totalCapped |
| search [sev=low] sort=default | 179 / 136 | 41 / 42 | wynik 2975 |
| search [sev=low] sort=published asc | 146 / 166 | 43 / 41 | wynik 2975 |
| search [sev=low] sort=severity | 176 / 168 | 42 / 42 | wynik 2975 |
| search [sev=low] sort=epss | 39 / 25 | 41 / 41 | wynik 2975 |
| search [kev] sort=default | 118 / 99 | 51 / 49 | wynik 182 |
| search [kev] sort=published asc | 91 / 54 | 51 / 51 | wynik 182 |
| search [kev] sort=severity | 61 / 83 | 49 / 51 | wynik 182 |
| search [kev] sort=epss | 70 / 85 | 50 / 46 | wynik 182 |
| search [!kev] sort=default | 31 / 26 | 4 / 3 | wynik 10000 totalCapped |
| search [!kev] sort=published asc | 328 / 204 | 41 / 43 | wynik 10000 totalCapped |
| search [!kev] sort=severity | 1272 / 1355 | 5 / 5 | wynik 10000 totalCapped |
| search [!kev] sort=epss | 1089 / 1185 | 5 / 4 | wynik 10000 totalCapped |
| search [mal] sort=default | 114 / 35 | 6 / 6 | wynik 10000 totalCapped |
| search [mal] sort=published asc | 771 / 827 | 42 / 45 | wynik 10000 totalCapped |
| search [mal] sort=severity | 971 / 869 | 16 / 11 | wynik 10000 totalCapped |
| search [mal] sort=epss | 1124 / 1193 | 40 / 32 | wynik 10000 totalCapped |
| search [!mal] sort=default | 35 / 16 | 5 / 5 | wynik 10000 totalCapped |
| search [!mal] sort=published asc | 860 / 928 | 27 / 27 | wynik 10000 totalCapped |
| search [!mal] sort=severity | 830 / 970 | 5 / 5 | wynik 10000 totalCapped |
| search [!mal] sort=epss | 1125 / 1113 | 5 / 4 | wynik 10000 totalCapped |
| search [epss>=0.5] sort=default | 489 / 414 | 54 / 52 | wynik 759 |
| search [epss>=0.5] sort=published asc | 422 / 398 | 56 / 52 | wynik 759 |
| search [epss>=0.5] sort=severity | 412 / 358 | 54 / 52 | wynik 759 |
| search [epss>=0.5] sort=epss | 376 / 414 | 54 / 52 | wynik 759 |
| search [epss>=0] sort=default | 17729 / 17030 | 6 / 5 | wynik 10000 totalCapped |
| search [epss>=0] sort=published asc | 16480 / 15487 | 31 / 31 | wynik 10000 totalCapped |
| search [epss>=0] sort=severity | 32131 / 15794 | 5 / 5 | wynik 10000 totalCapped |
| search [epss>=0] sort=epss | 18869 / 19245 | 5 / 4 | wynik 10000 totalCapped |
| search [cwe=79] sort=default | 1670 / 1847 | 36 / 36 | wynik 5002 |
| search [cwe=79] sort=published asc | 2606 / 2637 | 65 / 64 | wynik 5002 |
| search [cwe=79] sort=severity | 2756 / 2700 | 35 / 35 | wynik 5002 |
| search [cwe=79] sort=epss | 2722 / 2501 | 34 / 33 | wynik 5002 |
| search [src=GHSA] sort=default | 35 / 17 | 5 / 5 | wynik 10000 totalCapped |
| search [src=GHSA] sort=published asc | 896 / 847 | 33 / 32 | wynik 10000 totalCapped |
| search [src=GHSA] sort=severity | 910 / 1030 | 5 / 5 | wynik 10000 totalCapped |
| search [src=GHSA] sort=epss | 1243 / 1143 | 5 / 5 | wynik 10000 totalCapped |
| search [src=PYSEC] sort=default | 812 / 860 | 30 / 30 | wynik 8025 |
| search [src=PYSEC] sort=published asc | 1411 / 1617 | 52 / 53 | wynik 8025 |
| search [src=PYSEC] sort=severity | 1310 / 1239 | 29 / 29 | wynik 8025 |
| search [src=PYSEC] sort=epss | 1333 / 1443 | 29 / 30 | wynik 8025 |
| search [pub>=2025-01-01] sort=default | 25 / 11 | 5 / 5 | wynik 10000 totalCapped |
| search [pub>=2025-01-01] sort=published asc | 73 / 51 | 39 / 42 | wynik 10000 totalCapped |
| search [pub>=2025-01-01] sort=severity | 4528 / 5495 | 6 / 6 | wynik 10000 totalCapped |
| search [pub>=2025-01-01] sort=epss | 603 / 711 | 6 / 5 | wynik 10000 totalCapped |
| search [pub<=2018-01-01] sort=default | 2412 / 2340 | 42 / 42 | wynik 795 |
| search [pub<=2018-01-01] sort=published asc | 5 / 7 | 41 / 40 | wynik 795 |
| search [pub<=2018-01-01] sort=severity | 32 / 35 | 45 / 42 | wynik 795 |
| search [pub<=2018-01-01] sort=epss | 11 / 7 | 42 / 40 | wynik 795 |
| search [mod>=2026-11-01] sort=default | 6 / 4 | 24 / 23 | wynik 6241 |
| search [mod>=2026-11-01] sort=published asc | 369 / 294 | 41 / 40 | wynik 6241 |
| search [mod>=2026-11-01] sort=severity | 309 / 338 | 23 / 23 | wynik 6241 |
| search [mod>=2026-11-01] sort=epss | 112 / 56 | 24 / 24 | wynik 6241 |
| search [affectsMe] sort=default | 54 / 80 | 134 / 136 | wynik 221 |
| search [affectsMe] sort=published asc | 49 / 71 | 135 / 137 | wynik 221 |
| search [affectsMe] sort=severity | 57 / 69 | 134 / 133 | wynik 221 |
| search [affectsMe] sort=epss | 66 / 56 | 134 / 135 | wynik 221 |
| search [eco=npm + eco=Pub] | 2510 / 2052 | 51 / 52 | wynik 14 |
| search [eco=npm + eco=Pub] sort=epss | 2373 / 2259 | 50 / 50 | wynik 14 |
| search [eco=npm + sev=critical] | 3981 / 3968 | 8 / 8 | wynik 10000 totalCapped |
| search [eco=npm + sev=critical] sort=epss | 1435 / 1452 | 10 / 10 | wynik 10000 totalCapped |
| search [eco=npm + sev=low] | 324 / 240 | 56 / 58 | wynik 543 |
| search [eco=npm + sev=low] sort=epss | 73 / 59 | 59 / 63 | wynik 543 |
| search [eco=npm + kev] | 184 / 143 | 63 / 57 | wynik 15 |
| search [eco=npm + kev] sort=epss | 158 / 125 | 60 / 58 | wynik 15 |
| search [eco=npm + !kev] | 309 / 142 | 8 / 7 | wynik 10000 totalCapped |
| search [eco=npm + !kev] sort=epss | 2648 / 2350 | 8 / 8 | wynik 10000 totalCapped |
| search [eco=npm + mal] | 178 / 70 | 7 / 7 | wynik 10000 totalCapped |
| search [eco=npm + mal] sort=epss | 2179 / 2254 | 36 / 33 | wynik 10000 totalCapped |
| search [eco=npm + !mal] | 1140 / 884 | 30 / 31 | wynik 8249 |
| search [eco=npm + !mal] sort=epss | 2276 / 2247 | 32 / 31 | wynik 8249 |
| search [eco=npm + epss>=0.5] | 617 / 523 | 62 / 62 | wynik 54 |
| search [eco=npm + epss>=0.5] sort=epss | 495 / 593 | 61 / 63 | wynik 54 |
| search [eco=npm + epss>=0] | 22080 / 19285 | 33 / 32 | wynik 6753 |
| search [eco=npm + epss>=0] sort=epss | 20431 / 16959 | 32 / 32 | wynik 6753 |
| search [eco=npm + cwe=79] | 1222 / 2069 | 69 / 69 | wynik 974 |
| search [eco=npm + cwe=79] sort=epss | 2340 / 1941 | 68 / 68 | wynik 974 |
| search [eco=npm + src=GHSA] | 737 / 670 | 33 / 32 | wynik 8248 |
| search [eco=npm + src=GHSA] sort=epss | 1627 / 1650 | 33 / 33 | wynik 8248 |
| search [eco=npm + src=PYSEC] | 6006 / 6234 | 30 / 29 | wynik 0 |
| search [eco=npm + src=PYSEC] sort=epss | 946 / 1169 | 31 / 29 | wynik 0 |
| search [eco=npm + pub>=2025-01-01] | 169 / 61 | 11 / 10 | wynik 10000 totalCapped |
| search [eco=npm + pub>=2025-01-01] sort=epss | 1469 / 2169 | 12 / 12 | wynik 10000 totalCapped |
| search [eco=npm + pub<=2018-01-01] | 8083 / 7032 | 57 / 55 | wynik 50 |
| search [eco=npm + pub<=2018-01-01] sort=epss | 19 / 26 | 55 / 56 | wynik 50 |
| search [eco=npm + mod>=2026-11-01] | 55 / 27 | 28 / 29 | wynik 4022 |
| search [eco=npm + mod>=2026-11-01] sort=epss | 68 / 75 | 40 / 39 | wynik 4022 |
| search [eco=npm + affectsMe] | 49 / 47 | 133 / 136 | wynik 50 |
| search [eco=npm + affectsMe] sort=epss | 32 / 32 | 135 / 131 | wynik 50 |
| search [eco=Pub + sev=critical] | 3372 / 3538 | 26 / 25 | wynik 0 |
| search [eco=Pub + sev=critical] sort=epss | 1039 / 1029 | 25 / 25 | wynik 0 |
| search [eco=Pub + sev=low] | 295 / 221 | 50 / 48 | wynik 3 |
| search [eco=Pub + sev=low] sort=epss | 28 / 31 | 50 / 50 | wynik 3 |
| search [eco=Pub + kev] | 105 / 72 | 25 / 25 | wynik 0 |
| search [eco=Pub + kev] sort=epss | 132 / 145 | 25 / 25 | wynik 0 |
| search [eco=Pub + !kev] | 2994 / 2440 | 52 / 51 | wynik 14 |
| search [eco=Pub + !kev] sort=epss | 2475 / 2405 | 52 / 52 | wynik 14 |
| search [eco=Pub + mal] | 8115 / 8692 | 25 / 25 | wynik 0 |
| search [eco=Pub + mal] sort=epss | 2284 / 2236 | 26 / 25 | wynik 0 |
| search [eco=Pub + !mal] | 8711 / 12926 | 53 / 51 | wynik 14 |
| search [eco=Pub + !mal] sort=epss | 3504 / 2914 | 53 / 53 | wynik 14 |
| search [eco=Pub + epss>=0.5] | 752 / 510 | 25 / 25 | wynik 0 |
| search [eco=Pub + epss>=0.5] sort=epss | 676 / 586 | 25 / 25 | wynik 0 |
| search [eco=Pub + epss>=0] | 24145 / 19623 | 51 / 51 | wynik 11 |
| search [eco=Pub + epss>=0] sort=epss | 19463 / 19208 | 51 / 50 | wynik 11 |
| search [eco=Pub + cwe=79] | 7366 / 9761 | 25 / 25 | wynik 0 |
| search [eco=Pub + cwe=79] sort=epss | 2168 / 2091 | 25 / 25 | wynik 0 |
| search [eco=Pub + src=GHSA] | 9543 / 13919 | 51 / 51 | wynik 14 |
| search [eco=Pub + src=GHSA] sort=epss | 2873 / 3390 | 52 / 50 | wynik 14 |
| search [eco=Pub + src=PYSEC] | 14761 / 7047 | 25 / 25 | wynik 0 |
| search [eco=Pub + src=PYSEC] sort=epss | 1153 / 1269 | 25 / 25 | wynik 0 |
| search [eco=Pub + pub>=2025-01-01] | 10532 / 9899 | 50 / 49 | wynik 2 |
| search [eco=Pub + pub>=2025-01-01] sort=epss | 1638 / 1745 | 50 / 51 | wynik 2 |
| search [eco=Pub + pub<=2018-01-01] | 8863 / 7759 | 25 / 25 | wynik 0 |
| search [eco=Pub + pub<=2018-01-01] sort=epss | 8 / 7 | 25 / 25 | wynik 0 |
| search [eco=Pub + mod>=2026-11-01] | 95 / 46 | 25 / 25 | wynik 0 |
| search [eco=Pub + mod>=2026-11-01] sort=epss | 49 / 39 | 25 / 26 | wynik 0 |
| search [eco=Pub + affectsMe] | 46 / 33 | 25 / 25 | wynik 0 |
| search [eco=Pub + affectsMe] sort=epss | 36 / 42 | 26 / 25 | wynik 0 |
| search [sev=critical + sev=low] | 220 / 172 | 39 / 39 | wynik 2975 |
| search [sev=critical + sev=low] sort=epss | 47 / 22 | 39 / 39 | wynik 2975 |
| search [sev=critical + kev] | 75 / 34 | 54 / 54 | wynik 74 |
| search [sev=critical + kev] sort=epss | 27 / 22 | 53 / 53 | wynik 74 |
| search [sev=critical + !kev] | 2813 / 3304 | 6 / 6 | wynik 10000 totalCapped |
| search [sev=critical + !kev] sort=epss | 1584 / 903 | 9 / 7 | wynik 10000 totalCapped |
| search [sev=critical + mal] | 2829 / 2330 | 6 / 6 | wynik 10000 totalCapped |
| search [sev=critical + mal] sort=epss | 2717 / 3326 | 33 / 32 | wynik 10000 totalCapped |
| search [sev=critical + !mal] | 3982 / 3686 | 30 / 28 | wynik 5688 |
| search [sev=critical + !mal] sort=epss | 4028 / 3872 | 26 / 29 | wynik 5688 |
| search [sev=critical + epss>=0.5] | 305 / 160 | 57 / 56 | wynik 251 |
| search [sev=critical + epss>=0.5] sort=epss | 219 / 183 | 59 / 58 | wynik 251 |
| search [sev=critical + epss>=0] | 2780 / 2863 | 33 / 33 | wynik 4789 |
| search [sev=critical + epss>=0] sort=epss | 2627 / 2674 | 30 / 29 | wynik 4789 |
| search [sev=critical + cwe=79] | 3849 / 4140 | 69 / 65 | wynik 192 |
| search [sev=critical + cwe=79] sort=epss | 4060 / 3576 | 63 / 61 | wynik 192 |
| search [sev=critical + src=GHSA] | 3294 / 3543 | 32 / 31 | wynik 4957 |
| search [sev=critical + src=GHSA] sort=epss | 4350 / 4179 | 30 / 30 | wynik 4957 |
| search [sev=critical + src=PYSEC] | 3986 / 3528 | 57 / 56 | wynik 650 |
| search [sev=critical + src=PYSEC] sort=epss | 3215 / 3385 | 56 / 56 | wynik 650 |
| search [sev=critical + pub>=2025-01-01] | 2115 / 2136 | 8 / 8 | wynik 10000 totalCapped |
| search [sev=critical + pub>=2025-01-01] sort=epss | 2591 / 2294 | 9 / 9 | wynik 10000 totalCapped |
| search [sev=critical + pub<=2018-01-01] | 3751 / 4303 | 47 / 47 | wynik 26 |
| search [sev=critical + pub<=2018-01-01] sort=epss | 4252 / 3637 | 55 / 51 | wynik 26 |
| search [sev=critical + mod>=2026-11-01] | 3314 / 3451 | 25 / 26 | wynik 4233 |
| search [sev=critical + mod>=2026-11-01] sort=epss | 4146 / 3956 | 37 / 30 | wynik 4233 |
| search [sev=critical + affectsMe] | 11 / 7 | 137 / 139 | wynik 20 |
| search [sev=critical + affectsMe] sort=epss | 7 / 7 | 122 / 123 | wynik 20 |
| search [sev=low + kev] | 19 / 13 | 20 / 20 | wynik 0 |
| search [sev=low + kev] sort=epss | 13 / 12 | 19 / 22 | wynik 0 |
| search [sev=low + !kev] | 171 / 131 | 51 / 43 | wynik 2975 |
| search [sev=low + !kev] sort=epss | 45 / 29 | 42 / 40 | wynik 2975 |
| search [sev=low + mal] | 211 / 196 | 19 / 18 | wynik 0 |
| search [sev=low + mal] sort=epss | 201 / 220 | 18 / 19 | wynik 0 |
| search [sev=low + !mal] | 229 / 221 | 40 / 45 | wynik 2975 |
| search [sev=low + !mal] sort=epss | 246 / 231 | 44 / 42 | wynik 2975 |
| search [sev=low + epss>=0.5] | 159 / 144 | 40 / 41 | wynik 1 |
| search [sev=low + epss>=0.5] sort=epss | 146 / 176 | 43 / 40 | wynik 1 |
| search [sev=low + epss>=0] | 1533 / 1688 | 52 / 44 | wynik 2488 |
| search [sev=low + epss>=0] sort=epss | 1558 / 1605 | 44 / 47 | wynik 2488 |
| search [sev=low + cwe=79] | 323 / 276 | 44 / 42 | wynik 372 |
| search [sev=low + cwe=79] sort=epss | 240 / 242 | 49 / 42 | wynik 372 |
| search [sev=low + src=GHSA] | 244 / 237 | 40 / 43 | wynik 2798 |
| search [sev=low + src=GHSA] sort=epss | 268 / 250 | 40 / 40 | wynik 2798 |
| search [sev=low + src=PYSEC] | 218 / 222 | 40 / 41 | wynik 148 |
| search [sev=low + src=PYSEC] sort=epss | 221 / 204 | 41 / 39 | wynik 148 |
| search [sev=low + pub>=2025-01-01] | 262 / 231 | 41 / 42 | wynik 1700 |
| search [sev=low + pub>=2025-01-01] sort=epss | 249 / 246 | 42 / 47 | wynik 1700 |
| search [sev=low + pub<=2018-01-01] | 223 / 223 | 40 / 39 | wynik 11 |
| search [sev=low + pub<=2018-01-01] sort=epss | 220 / 215 | 38 / 38 | wynik 11 |
| search [sev=low + mod>=2026-11-01] | 213 / 202 | 47 / 41 | wynik 108 |
| search [sev=low + mod>=2026-11-01] sort=epss | 203 / 221 | 48 / 42 | wynik 108 |
| search [sev=low + affectsMe] | 6 / 4 | 50 / 50 | wynik 9 |
| search [sev=low + affectsMe] sort=epss | 3 / 3 | 42 / 44 | wynik 9 |
| search [kev + !kev] | 17 / 22 | 4 / 4 | wynik 10000 totalCapped |
| search [kev + !kev] sort=epss | 662 / 697 | 4 / 4 | wynik 10000 totalCapped |
| search [kev + mal] | 54 / 62 | 27 / 25 | wynik 0 |
| search [kev + mal] sort=epss | 57 / 60 | 24 / 23 | wynik 0 |
| search [kev + !mal] | 65 / 64 | 51 / 50 | wynik 182 |
| search [kev + !mal] sort=epss | 64 / 63 | 47 / 46 | wynik 182 |
| search [kev + epss>=0.5] | 181 / 169 | 47 / 47 | wynik 157 |
| search [kev + epss>=0.5] sort=epss | 169 / 167 | 47 / 47 | wynik 157 |
| search [kev + epss>=0] | 994 / 1004 | 47 / 46 | wynik 182 |
| search [kev + epss>=0] sort=epss | 940 / 1208 | 46 / 47 | wynik 182 |
| search [kev + cwe=79] | 51 / 56 | 45 / 44 | wynik 1 |
| search [kev + cwe=79] sort=epss | 50 / 53 | 44 / 44 | wynik 1 |
| search [kev + src=GHSA] | 61 / 56 | 48 / 48 | wynik 140 |
| search [kev + src=GHSA] sort=epss | 65 / 67 | 48 / 47 | wynik 140 |
| search [kev + src=PYSEC] | 65 / 62 | 46 / 46 | wynik 25 |
| search [kev + src=PYSEC] sort=epss | 59 / 58 | 47 / 52 | wynik 25 |
| search [kev + pub>=2025-01-01] | 54 / 58 | 54 / 52 | wynik 69 |
| search [kev + pub>=2025-01-01] sort=epss | 55 / 66 | 50 / 51 | wynik 69 |
| search [kev + pub<=2018-01-01] | 50 / 58 | 48 / 46 | wynik 2 |
| search [kev + pub<=2018-01-01] sort=epss | 60 / 54 | 53 / 48 | wynik 2 |
| search [kev + mod>=2026-11-01] | 62 / 58 | 49 / 48 | wynik 11 |
| search [kev + mod>=2026-11-01] sort=epss | 58 / 58 | 48 / 50 | wynik 11 |
| search [kev + affectsMe] | 59 / 50 | 49 / 48 | wynik 4 |
| search [kev + affectsMe] sort=epss | 47 / 56 | 50 / 46 | wynik 4 |
| search [!kev + mal] | 77 / 44 | 7 / 7 | wynik 10000 totalCapped |
| search [!kev + mal] sort=epss | 771 / 834 | 34 / 34 | wynik 10000 totalCapped |
| search [!kev + !mal] | 33 / 18 | 5 / 4 | wynik 10000 totalCapped |
| search [!kev + !mal] sort=epss | 756 / 718 | 4 / 4 | wynik 10000 totalCapped |
| search [!kev + epss>=0.5] | 283 / 243 | 59 / 60 | wynik 602 |
| search [!kev + epss>=0.5] sort=epss | 244 / 259 | 58 / 57 | wynik 602 |
| search [!kev + epss>=0] | 10313 / 11473 | 6 / 5 | wynik 10000 totalCapped |
| search [!kev + epss>=0] sort=epss | 11257 / 10766 | 4 / 4 | wynik 10000 totalCapped |
| search [!kev + cwe=79] | 1010 / 1107 | 37 / 37 | wynik 5001 |
| search [!kev + cwe=79] sort=epss | 2165 / 1988 | 37 / 37 | wynik 5001 |
| search [!kev + src=GHSA] | 45 / 32 | 5 / 4 | wynik 10000 totalCapped |
| search [!kev + src=GHSA] sort=epss | 867 / 786 | 4 / 4 | wynik 10000 totalCapped |
| search [!kev + src=PYSEC] | 673 / 665 | 33 / 34 | wynik 8000 |
| search [!kev + src=PYSEC] sort=epss | 1094 / 1084 | 33 / 32 | wynik 8000 |
| search [!kev + pub>=2025-01-01] | 19 / 14 | 5 / 5 | wynik 10000 totalCapped |
| search [!kev + pub>=2025-01-01] sort=epss | 457 / 523 | 6 / 5 | wynik 10000 totalCapped |
| search [!kev + pub<=2018-01-01] | 1518 / 1511 | 54 / 54 | wynik 793 |
| search [!kev + pub<=2018-01-01] sort=epss | 19 / 12 | 55 / 55 | wynik 793 |
| search [!kev + mod>=2026-11-01] | 11 / 10 | 28 / 28 | wynik 6230 |
| search [!kev + mod>=2026-11-01] sort=epss | 36 / 32 | 31 / 31 | wynik 6230 |
| search [!kev + affectsMe] | 35 / 35 | 153 / 161 | wynik 217 |
| search [!kev + affectsMe] sort=epss | 34 / 28 | 165 / 165 | wynik 217 |
| search [mal + !mal] | 13 / 7 | 6 / 7 | wynik 10000 totalCapped |
| search [mal + !mal] sort=epss | 598 / 657 | 5 / 5 | wynik 10000 totalCapped |
| search [mal + epss>=0.5] | 302 / 287 | 29 / 29 | wynik 0 |
| search [mal + epss>=0.5] sort=epss | 313 / 259 | 28 / 29 | wynik 0 |
| search [mal + epss>=0] | 10474 / 9984 | 60 / 64 | wynik 18 |
| search [mal + epss>=0] sort=epss | 10381 / 10822 | 65 / 64 | wynik 18 |
| search [mal + cwe=79] | 4197 / 4154 | 38 / 32 | wynik 0 |
| search [mal + cwe=79] sort=epss | 928 / 938 | 35 / 33 | wynik 0 |
| search [mal + src=GHSA] | 4064 / 3904 | 27 / 27 | wynik 0 |
| search [mal + src=GHSA] sort=epss | 728 / 806 | 29 / 32 | wynik 0 |
| search [mal + src=PYSEC] | 4093 / 5596 | 29 / 28 | wynik 0 |
| search [mal + src=PYSEC] sort=epss | 771 / 820 | 32 / 27 | wynik 0 |
| search [mal + pub>=2025-01-01] | 251 / 157 | 9 / 8 | wynik 10000 totalCapped |
| search [mal + pub>=2025-01-01] sort=epss | 2986 / 3798 | 35 / 32 | wynik 10000 totalCapped |
| search [mal + pub<=2018-01-01] | 4101 / 3943 | 22 / 23 | wynik 0 |
| search [mal + pub<=2018-01-01] sort=epss | 30 / 29 | 24 / 23 | wynik 0 |
| search [mal + mod>=2026-11-01] | 148 / 136 | 25 / 25 | wynik 4009 |
| search [mal + mod>=2026-11-01] sort=epss | 270 / 275 | 53 / 54 | wynik 4009 |
| search [mal + affectsMe] | 30 / 23 | 131 / 130 | wynik 1 |
| search [mal + affectsMe] sort=epss | 21 / 25 | 131 / 133 | wynik 1 |
| search [!mal + epss>=0.5] | 339 / 350 | 48 / 50 | wynik 759 |
| search [!mal + epss>=0.5] sort=epss | 382 / 352 | 47 / 46 | wynik 759 |
| search [!mal + epss>=0] | 11381 / 9855 | 6 / 5 | wynik 10000 totalCapped |
| search [!mal + epss>=0] sort=epss | 9971 / 8876 | 5 / 4 | wynik 10000 totalCapped |
| search [!mal + cwe=79] | 560 / 562 | 31 / 30 | wynik 5002 |
| search [!mal + cwe=79] sort=epss | 1100 / 1087 | 32 / 29 | wynik 5002 |
| search [!mal + src=GHSA] | 17 / 8 | 5 / 5 | wynik 10000 totalCapped |
| search [!mal + src=GHSA] sort=epss | 547 / 539 | 5 / 5 | wynik 10000 totalCapped |
| search [!mal + src=PYSEC] | 454 / 437 | 25 / 25 | wynik 8025 |
| search [!mal + src=PYSEC] sort=epss | 812 / 853 | 25 / 25 | wynik 8025 |
| search [!mal + pub>=2025-01-01] | 1339 / 1176 | 6 / 5 | wynik 10000 totalCapped |
| search [!mal + pub>=2025-01-01] sort=epss | 3840 / 3780 | 5 / 5 | wynik 10000 totalCapped |
| search [!mal + pub<=2018-01-01] | 1204 / 1199 | 41 / 45 | wynik 795 |
| search [!mal + pub<=2018-01-01] sort=epss | 40 / 37 | 44 / 43 | wynik 795 |
| search [!mal + mod>=2026-11-01] | 141 / 143 | 44 / 44 | wynik 2232 |
| search [!mal + mod>=2026-11-01] sort=epss | 272 / 267 | 46 / 45 | wynik 2232 |
| search [!mal + affectsMe] | 25 / 22 | 66 / 67 | wynik 220 |
| search [!mal + affectsMe] sort=epss | 25 / 22 | 66 / 64 | wynik 220 |
| search [epss>=0.5 + epss>=0] | 9609 / 9289 | 6 / 5 | wynik 10000 totalCapped |
| search [epss>=0.5 + epss>=0] sort=epss | 9567 / 9088 | 5 / 4 | wynik 10000 totalCapped |
| search [epss>=0.5 + cwe=79] | 238 / 241 | 50 / 49 | wynik 72 |
| search [epss>=0.5 + cwe=79] sort=epss | 237 / 225 | 51 / 51 | wynik 72 |
| search [epss>=0.5 + src=GHSA] | 225 / 231 | 50 / 50 | wynik 624 |
| search [epss>=0.5 + src=GHSA] sort=epss | 232 / 233 | 50 / 50 | wynik 624 |
| search [epss>=0.5 + src=PYSEC] | 235 / 242 | 50 / 50 | wynik 79 |
| search [epss>=0.5 + src=PYSEC] sort=epss | 226 / 228 | 49 / 49 | wynik 79 |
| search [epss>=0.5 + pub>=2025-01-01] | 246 / 224 | 50 / 50 | wynik 124 |
| search [epss>=0.5 + pub>=2025-01-01] sort=epss | 227 / 236 | 49 / 51 | wynik 124 |
| search [epss>=0.5 + pub<=2018-01-01] | 219 / 237 | 48 / 47 | wynik 7 |
| search [epss>=0.5 + pub<=2018-01-01] sort=epss | 232 / 221 | 49 / 51 | wynik 7 |
| search [epss>=0.5 + mod>=2026-11-01] | 227 / 234 | 50 / 52 | wynik 11 |
| search [epss>=0.5 + mod>=2026-11-01] sort=epss | 247 / 232 | 51 / 52 | wynik 11 |
| search [epss>=0.5 + affectsMe] | 230 / 242 | 53 / 52 | wynik 8 |
| search [epss>=0.5 + affectsMe] sort=epss | 245 / 224 | 51 / 50 | wynik 8 |
| search [epss>=0 + cwe=79] | 10410 / 10774 | 34 / 32 | wynik 4625 |
| search [epss>=0 + cwe=79] sort=epss | 10920 / 10407 | 31 / 31 | wynik 4625 |
| search [epss>=0 + src=GHSA] | 9417 / 9359 | 6 / 5 | wynik 10000 totalCapped |
| search [epss>=0 + src=GHSA] sort=epss | 9144 / 8768 | 5 / 5 | wynik 10000 totalCapped |
| search [epss>=0 + src=PYSEC] | 10426 / 10120 | 29 / 29 | wynik 7643 |
| search [epss>=0 + src=PYSEC] sort=epss | 9930 / 9921 | 28 / 27 | wynik 7643 |
| search [epss>=0 + pub>=2025-01-01] | 9297 / 10103 | 7 / 7 | wynik 10000 totalCapped |
| search [epss>=0 + pub>=2025-01-01] sort=epss | 9876 / 10239 | 6 / 6 | wynik 10000 totalCapped |
| search [epss>=0 + pub<=2018-01-01] | 9753 / 10724 | 49 / 51 | wynik 732 |
| search [epss>=0 + pub<=2018-01-01] sort=epss | 10094 / 10533 | 51 / 51 | wynik 732 |
| search [epss>=0 + mod>=2026-11-01] | 10090 / 10315 | 53 / 51 | wynik 1935 |
| search [epss>=0 + mod>=2026-11-01] sort=epss | 10670 / 11521 | 51 / 51 | wynik 1935 |
| search [epss>=0 + affectsMe] | 10498 / 14056 | 70 / 72 | wynik 218 |
| search [epss>=0 + affectsMe] sort=epss | 11463 / 11475 | 72 / 73 | wynik 218 |
| search [cwe=79 + src=GHSA] | 666 / 681 | 40 / 37 | wynik 4992 |
| search [cwe=79 + src=GHSA] sort=epss | 1221 / 1198 | 35 / 34 | wynik 4992 |
| search [cwe=79 + src=PYSEC] | 5527 / 5155 | 32 / 31 | wynik 0 |
| search [cwe=79 + src=PYSEC] sort=epss | 1337 / 1341 | 31 / 31 | wynik 0 |
| search [cwe=79 + pub>=2025-01-01] | 2350 / 2426 | 66 / 65 | wynik 1426 |
| search [cwe=79 + pub>=2025-01-01] sort=epss | 4991 / 5671 | 66 / 68 | wynik 1426 |
| search [cwe=79 + pub<=2018-01-01] | 3658 / 3173 | 66 / 65 | wynik 46 |
| search [cwe=79 + pub<=2018-01-01] sort=epss | 35 / 34 | 66 / 65 | wynik 46 |
| search [cwe=79 + mod>=2026-11-01] | 180 / 159 | 66 / 67 | wynik 82 |
| search [cwe=79 + mod>=2026-11-01] sort=epss | 259 / 287 | 65 / 67 | wynik 82 |
| search [cwe=79 + affectsMe] | 22 / 21 | 68 / 65 | wynik 6 |
| search [cwe=79 + affectsMe] sort=epss | 24 / 20 | 66 / 66 | wynik 6 |
| search [src=GHSA + src=PYSEC] | 429 / 438 | 31 / 31 | wynik 8025 |
| search [src=GHSA + src=PYSEC] sort=epss | 753 / 762 | 30 / 29 | wynik 8025 |
| search [src=GHSA + pub>=2025-01-01] | 1481 / 1404 | 8 / 7 | wynik 10000 totalCapped |
| search [src=GHSA + pub>=2025-01-01] sort=epss | 4067 / 3904 | 7 / 7 | wynik 10000 totalCapped |
| search [src=GHSA + pub<=2018-01-01] | 2801 / 3014 | 54 / 54 | wynik 221 |
| search [src=GHSA + pub<=2018-01-01] sort=epss | 53 / 39 | 54 / 55 | wynik 221 |
| search [src=GHSA + mod>=2026-11-01] | 175 / 161 | 57 / 55 | wynik 1203 |
| search [src=GHSA + mod>=2026-11-01] sort=epss | 395 / 346 | 55 / 57 | wynik 1203 |
| search [src=GHSA + affectsMe] | 27 / 26 | 72 / 75 | wynik 171 |
| search [src=GHSA + affectsMe] sort=epss | 28 / 25 | 71 / 72 | wynik 171 |
| search [src=PYSEC + pub>=2025-01-01] | 2463 / 2253 | 30 / 30 | wynik 4671 |
| search [src=PYSEC + pub>=2025-01-01] sort=epss | 5861 / 4311 | 29 / 29 | wynik 4671 |
| search [src=PYSEC + pub<=2018-01-01] | 1100 / 1160 | 53 / 51 | wynik 555 |
| search [src=PYSEC + pub<=2018-01-01] sort=epss | 37 / 35 | 53 / 51 | wynik 555 |
| search [src=PYSEC + mod>=2026-11-01] | 207 / 222 | 54 / 53 | wynik 51 |
| search [src=PYSEC + mod>=2026-11-01] sort=epss | 268 / 298 | 58 / 55 | wynik 51 |
| search [src=PYSEC + affectsMe] | 27 / 25 | 58 / 54 | wynik 49 |
| search [src=PYSEC + affectsMe] sort=epss | 24 / 22 | 55 / 55 | wynik 49 |
| search [pub>=2025-01-01 + pub<=2018-01-01] | 1 / 1 | 24 / 23 | wynik 0 |
| search [pub>=2025-01-01 + pub<=2018-01-01] sort=epss | 1 / 0 | 23 / 22 | wynik 0 |
| search [pub>=2025-01-01 + mod>=2026-11-01] | 2513 / 2421 | 27 / 25 | wynik 5757 |
| search [pub>=2025-01-01 + mod>=2026-11-01] sort=epss | 7017 / 10382 | 28 / 29 | wynik 5757 |
| search [pub>=2025-01-01 + affectsMe] | 58 / 41 | 129 / 127 | wynik 80 |
| search [pub>=2025-01-01 + affectsMe] sort=epss | 83 / 76 | 128 / 128 | wynik 80 |
| search [pub<=2018-01-01 + mod>=2026-11-01] | 300 / 249 | 19 / 18 | wynik 0 |
| search [pub<=2018-01-01 + mod>=2026-11-01] sort=epss | 49 / 56 | 19 / 18 | wynik 0 |
| search [pub<=2018-01-01 + affectsMe] | 32 / 35 | 38 / 37 | wynik 1 |
| search [pub<=2018-01-01 + affectsMe] sort=epss | 30 / 63 | 37 / 37 | wynik 1 |
| search [mod>=2026-11-01 + affectsMe] | 39 / 32 | 41 / 41 | wynik 4 |
| search [mod>=2026-11-01 + affectsMe] sort=epss | 35 / 38 | 41 / 41 | wynik 4 |

## Zmiany w schemacie (migracja 2, dopisana; migracja 1 bez zmian)

- `adv_search`: wąska kopia kolumn, po których panel filtruje i sortuje (jeden wiersz na wpis): `id`, `fts` (rowid w `advisory_fts`), `sev` (0–4), `cvss`, `published`, `modified`, `malicious`, `source`, `cwe`, `ecos` (maska bitowa ekosystemów), `kev`, `epss`. Indeksy: `adv_search_fts`, `adv_search_nofts` (częściowy), `adv_search_mod`, `adv_search_pub`, `adv_search_sev (sev, cvss, id)`, `adv_search_epss`, `adv_search_kev` (częściowy). Pełny skan tabeli trwa 45–65 ms, więc żaden plan nie może być dużo gorszy.
- `eco_bit`: ekosystem → bit (bit 62 = ekosystem bez własnego bitu, wtedy filtr sprawdza `affected`).
- `adv_cve (rid, cve)` + indeks `adv_cve_cve`: zbiór CVE wpisu (id i aliasy), do KEV i EPSS.
- `project.last_scan_warnings TEXT NOT NULL DEFAULT '[]'`: ostrzeżenia ostatniego skanu (do 50), patrz „Bezpieczeństwo”.
- Wyzwalacze na `advisory`, `affected`, `alias`, `kev` utrzymują `adv_search` i `adv_cve`. Na `epss` celowo bez wyzwalaczy: zbiorcza wymiana EPSS trwała z nimi 19 s (wariant ze znacznikami 4,4 s) zamiast 1,5 s. Po aktualizacji kanału EPSS silnik przelicza `adv_search.epss` w tle porcjami (`search.epss_cursor`).
- `feeds/osv-store.ts`: przy imporcie wpisu ustawia `adv_search.fts` (rowid FTS = wyhash id, ten sam co dotąd).
- Meta: `search.phase` (`fill` → `verify` → `repair` → `finish` → `ready`), `search.cursor`, `search.epss_cursor`, `stats.public`, `selfcheck.integrity_full_at`.

## Migracja na prawdziwej bazie

Zmierzone na kopii prawdziwej bazy (1,19 GB, schemat 1), `bench-real.ts --after`:

| Etap | Wynik |
|---|---|
| Migracja 2 (DDL, w transakcji startu) | 21 ms |
| Budowa pomocników w tle | 18,7 s w 225 krokach |
| Najdłuższy krok (pętla zablokowana) | 162 ms |
| Przyrost pliku | +70,3 MB (ok. 6%) |

Pierwsza wersja budowy (przed podziałem na fazy) trwała 49 s, przyrost był ten sam.

Sama migracja (DDL) jest natychmiastowa: tworzy puste tabele i wyzwalacze, ustawia `search.phase = fill`. Wypełnienie idzie w tle po starcie demona małymi transakcjami (`BEGIN IMMEDIATE`, porcja dobierana tak, by krok trwał 40–80 ms, oddanie pętli przez `setTimeout` między krokami). Do czasu `ready` wyszukiwarka używa starych zapytań (z limitem liczenia 10 000), więc wyniki są poprawne od pierwszej sekundy. Na końcu `ANALYZE adv_search` i `ANALYZE adv_cve` (z `analysis_limit = 1000`).

Faza `fill` zakłada mapowanie FTS przez hash id (tak zapisuje osv-store), `verify` tylko czyta i sprawdza, `repair` poprawia wyłącznie wiersze bez mapowania (np. wpisy sprzed hashowania). Pierwsza wersja, która aktualizowała mapowanie w kolejności FTS, trwała 120 s (losowe zapisy).

## Rematch po aktualizacji kanału

Po aktualizacji kanału demon dopasowuje projekty od nowa. Dotąd robił to synchronicznie: projekt z 1000 komponentów to 1,4 s zablokowanej pętli, a jeden popularny pakiet (django: 601 wpisów, airflow: 309) to 0,2–0,5 s. Teraz zaplanowany rematch (`feed.finished`) idzie w tle: dopasowanie jest pocięte na jednostki (jeden wpis albo jedna wersja kandydująca), pętla wraca co ok. 40 ms, a wynik trafia do pamięci `Matcher` (memo `check` i `match`). Zapis ustaleń to potem jedna krótka transakcja (26 ms dla 1000 komponentów). Rematche nie nakładają się (kolejny czeka na poprzedni), `stop()` przerywa przy następnym kawałku. Na prawdziwej bazie: najdłuższa blokada 53 ms, całość 3,8 s.

Synchroniczne `engine.rematch()` (kontrakt bez zmian, wywoływane na żądanie) zostało jak było.

## Statystyki, integralność, kanarki

- `/stats`: część publiczna (liczby wpisów, rozkład ważności, KEV, EPSS, ekosystemy) liczona w tle krokami (`adv_search` czytana po 40 000 wierszy, najdłuższy krok ok. 50 ms) i trzymana w `meta.stats.public`; unieważniana po każdej aktualizacji kanału i po zbudowaniu pomocników, odświeżana najpóźniej co 6 h. Część lokalna (projekty, ustalenia) liczona na żywo, jest tania. Odpowiedź ma `computedAt` (kiedy policzono część publiczną) i `pending: true` tylko wtedy, gdy nie ma jeszcze żadnego pełnego wyniku (pierwszy start; część publiczna jest wtedy pusta). W czasie przeliczania zwracany jest poprzedni wynik.
- `db.integrity`: w osobnym procesie (`czujka internal dbcheck <plik> [--quick]`, połączenie read-only, wynik jedną linią JSON). Pełne `integrity_check` raz w tygodniu, w pozostałe dni `quick_check`. Bazy mniejsze niż 8 MB i `:memory:` sprawdzane w procesie. Przekroczenie czasu albo brak wyniku = `warn`, nie `fail`.
- `canary.malicious`: rekord wybierany przez indeks `advisory_modified` (najnowsze 200), awaryjnie zakres klucza `MAL-`; zamiast skanu całej tabeli.

## Czego nie dało się zejść poniżej 300 ms

- `checkPackages` z 500 pakietami (maksymalna partia): 0,85–0,9 s (przed 0,7–1,2 s). Koszt to `isAffected` ze skanera (0,1–0,7 ms na wpis, airflow ma 309 wpisów) i sprawdzenie S-02 (czy wersja naprawcza nie jest złośliwa ani objęta innym wpisem high/critical). Kontrakt jest synchroniczny. Panel i MCP pytają zwykle o kilka pakietów (kilka ms). Do zrobienia w `src/scan`: cache parsowania zakresów w `isAffected`; w HTTP/MCP: mniejsza partia albo dzielenie po 100.
- Synchroniczne `rematch()` dużego projektu: 1,4 s (przed 1,2–1,3 s). Demon go nie używa po aktualizacji kanału (tam idzie wersja w tle), zostaje dla wywołań na żądanie.
- Pełne `integrity_check` (15 s) i `quick_check` (9 s): w osobnym procesie, pętla demona zablokowana najwyżej 30 ms.
- Import kanału EPSS w `src/feeds` (patrz niżej).

Wolniej niż przed, ale poniżej 300 ms: `ecosystem=npm package=lodash` (7 → 75 ms) i `affectsMe=true` (60 → 145 ms), bo idą przez wspólną ścieżkę z filtrami na `adv_search`.

## Uwagi do kontraktu (HTTP, MCP, panel)

- Wynik wyszukiwania (`AdvisoryPage`) ma opcjonalne pola:
  - `totalCapped: true`: pasujących jest więcej niż `total` (= 10 000). Panel pokazuje „10 000+”.
  - `totalApprox: true`: `total` jest szacunkiem (szerokie zapytanie pełnotekstowe z filtrami: sprawdzono do 200 kandydatów, reszta z odsetka trafień).
  - `rankApprox: true`: przy szerokim zapytaniu pełnotekstowym (ponad 15 000 trafień) kolejność „trafność” jest zastąpiona „najnowsze najpierw”.
  - `partial: true`: szerokie zapytanie znalazło mniej wyników niż `limit` w budżecie prób; kolejne strony mogą nic nie dodać.
- Sortowanie: przy równych kluczach kolejność rozstrzyga `id` (wcześniej niezdefiniowana). Puste daty i CVSS idą na koniec w obu kierunkach; brak EPSS liczy się jak najniższy (pierwszy przy `asc`, ostatni przy `desc`, jak `-1` w 0.1).
- EPSS w wynikach wyszukiwania może przez kilkanaście sekund po aktualizacji kanału EPSS pokazywać poprzednie wartości (przeliczenie w tle); szczegóły wpisu i `checkPackages` czytają EPSS na żywo.
- `stats()` zwraca `computedAt` i `pending`.
- Feedy (zmiana sesji głównej): skan i `checkPackages` nigdy nie włączają feedu. `ScanSummary.enabledFeeds` jest zawsze `[]`. Ekosystem, którego feed użytkownik wyłączył, daje w skanie jedno ostrzeżenie na feed `{ code: "feed_disabled_by_user", file: "<id feedu>" }` (informacyjne, nie czyni skanu niepełnym i nie zamyka bramki), a w `checkPackages` notę `feed_disabled_by_user` obok `feed.missing` i werdyktu `feed_missing`. Feed włączony, ale jeszcze niepobrany: jak dotąd `feed.missing`.
- Import kanału EPSS w `src/feeds` (zbiorcza wymiana ok. 300 tys. wierszy) blokuje pętlę 1,5–3,8 s. To kod kanałów, poza zakresem tej zmiany: trzeba go podzielić na porcje albo przenieść do osobnego procesu.

## Bezpieczeństwo

- **S-01/S-08: nieudany lub niepełny skan zamyka bramkę.** Skan, który rzucił wyjątek, nie zmienia komponentów ani ustaleń (nic nie jest zamykane jako naprawione) i ustawia `lastScanStatus = "error"`. Skan z ostrzeżeniem z listy `INCOMPLETE_WARNING_CODES` (`src/scan/incomplete.ts`, np. `manifest.parse_failed`, `file.too_large`, `scan.limit_files`, `scan.timeout`) zachowuje komponenty, których nie widział, nie zamyka ustaleń i ustawia `lastScanStatus = "partial"`. Bramka zostaje zamknięta do pierwszego pełnego, udanego skanu. Stan jest trwały: `project.last_scan_status` (istniejąca kolumna) i nowa kolumna `project.last_scan_warnings` (JSON, do 50 ostrzeżeń).
  - `ScanSummary.blockReasons`, `ProjectStatus.blockReasons`: kody `findings`, `scan.failed`, `scan.incomplete`.
  - `ProjectStatus.lastScanStatus`, `ProjectStatus.lastScanWarnings`.
  - Światło projektu po nieudanym lub niepełnym skanie najmniej `warn`.
  - `Overview.projects[]`: `blocked`, `blockReasons`, `lastScanStatus`.
- **S-02: bezpieczna wersja.** `safeVersion` i `fixedVersion` ustaleń nigdy nie wskazują wersji objętej rekordem złośliwym (`MAL-*`, `malicious`) ani innym znanym wpisem high/critical tego pakietu. Kandydaci to wersje naprawcze wszystkich wpisów pakietu, wybierana jest najniższa czysta. Brak czystej: `safeVersion: null` i nota `no_clean_version`. Pakiet złośliwy w całości nigdy nie dostaje `safeVersion`.
- **S-13: tylko ścieżki lokalne.** `registerProject` i każda ścieżka wchodząca do silnika przechodzi `assertLocalPath` (`src/core/localpath.ts`) przed i po `realpath`. UNC, `\\?\`, `\\.\`, strumienie NTFS i nazwy urządzeń: `CzujkaError("path.not_local", 400)`. Wyszukanie projektu po ścieżce sieciowej nie dotyka systemu plików (wynik: `project.not_found`).
- **S-18: kolejka skanów.** Jeden skan naraz, do 8 w kolejce; kolejny: `CzujkaError("scan.busy", 429, { queued })`. Ten sam projekt nie trafia do kolejki dwa razy (wołający dostaje tę samą obietnicę).
- **S-12: `perms.data_dir`.** Na Windows poza dotychczasowym sprawdzeniem `run` i tokenu czyta DACL katalogu danych przez `%SystemRoot%\System32\icacls.exe` (pełna ścieżka, nigdy PATH, przez istniejący runner) w formie SDDL (`/save`, SID-y zamiast zlokalizowanych nazw). Wpis „allow” z prawem zapisu dla Everyone, Users, Authenticated Users, Anonymous, Guests albo Interactive = `fail` (`homeWritable`). Brak `icacls.exe` = część pominięta (`home: "skipped"`), nie błąd. POSIX: brak praw grupy i innych dla katalogu danych, `run` i tokenu (0700/0600).
- Kanarki nie zakładają, że konkretna wersja jest czysta: lodash sprawdza, że ten sam wpis przestaje pasować w wersji naprawczej (4.17.21 ma dziś nowsze wpisy, czysta jest 4.18.0).

Nowe kody dla MCP i HTTP: `scan.failed`, `scan.incomplete` (w `blockReasons`), `scan.busy` (429), `path.not_local` (400), nota `no_clean_version` w `checkPackages`.
