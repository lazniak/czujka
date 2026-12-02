# sklep-demo: projekt celowo podatny

Fikcyjny sklep internetowy do pokazu Czujki. **Nie uruchamiać i nie wdrażać.** Zależności i konfiguracja są dobrane tak, żeby pokazać każdy rodzaj znaleziska:

| Plik | Co pokazuje |
|---|---|
| `package.json`, `package-lock.json` | Stare paczki npm ze znanymi lukami (lodash, minimist, axios) i paczka opisana jako złośliwa (event-stream 3.3.6 z flatmap-stream) |
| `platnosci/pom.xml` | Log4Shell: log4j-core 2.14.1 (CVE-2021-44228, na liście CISA KEV) |
| `api/requirements.txt` | Stare wersje Django, requests, PyYAML, Jinja2 |
| `Dockerfile` | Środowisko po końcu wsparcia (Node.js 14), praca jako root, `curl | sh` |
| `docker-compose.yml` | Baza wystawiona na 0.0.0.0, hasło domyślne, tryb uprzywilejowany, gniazdo Dockera |
| `.github/workflows/ci.yml` | Akcje przypięte do tagu, `pull_request_target` z kodem z PR, zbyt szerokie uprawnienia |

Żaden z tych plików nie zawiera prawdziwych sekretów.
