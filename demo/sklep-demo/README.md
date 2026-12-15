# sklep-demo: projekt pokazowy po naprawie

Fikcyjny sklep internetowy do pokazu Czujki. **Nie uruchamiać i nie wdrażać.** Do 7 grudnia 2026 projekt był celowo podatny. Potem naprawiono wszystkie znaleziska, żeby pokazać stan „po”: bramka przechodzi.

| Plik | Co naprawiono |
|---|---|
| `package.json`, `package-lock.json` | Usunięta złośliwa paczka event-stream 3.3.6 (z flatmap-stream). axios 1.20.0, lodash 4.18.1, minimist 1.2.8, express 5.1.0, jsonwebtoken 9.0.2, node-fetch 2.7.0, Node.js 24 |
| `platnosci/pom.xml` | log4j-core 2.25.4 (koniec Log4Shell), spring-beans 6.2.12, jackson-databind 2.21.7 |
| `api/requirements.txt` | Django 5.2.17, requests 2.33.0, PyYAML 6.0.3, Jinja2 3.1.6, urllib3 2.8.0 |
| `Dockerfile` | Wspierany Node.js 24, użytkownik `node` zamiast root, `npm ci`, bez sekretów w obrazie, bez `ADD` z adresu i `curl \| sh` |
| `docker-compose.yml` | Porty tylko na 127.0.0.1, hasło bazy z pliku sekretu (`secrets/db_password.txt`, poza gitem), przypięte wersje Postgres 17 i Redis 8.2, bez trybu uprzywilejowanego, gniazda Dockera i sieci hosta |
| `.github/workflows/ci.yml` | `pull_request` zamiast `pull_request_target`, uprawnienia tylko do odczytu, akcje przypięte do SHA, usunięta skompromitowana `tj-actions/changed-files`, tytuł PR przez zmienną środowiskową |

Wersja celowo podatna (stan „przed”) jest w historii: `git archive c238082 demo/sklep-demo | tar -x`.

Żaden z tych plików nie zawiera prawdziwych sekretów.
