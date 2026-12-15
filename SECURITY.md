# Bezpieczeństwo

Czujka 0.0.1a to prototyp (alfa). Nie przeszedł niezależnego audytu.

## Jak zgłosić lukę w Czujce

Napisz na biuro@hexart.pl z tematem: **Czujka: zgłoszenie luki**.

Podaj:

- wersję z polecenia `czujka version`,
- system operacyjny i jego wersję,
- kroki, które prowadzą do problemu,
- skutek: co da się osiągnąć albo zepsuć.

Prosimy o nieujawnianie luki publicznie, zanim będzie poprawka, najwyżej przez 90 dni od zgłoszenia.

Klucza PGP do szyfrowania zgłoszeń jeszcze nie ma. Nie wysyłaj w zgłoszeniu cudzych danych ani sekretów, wystarczy opis i kroki. Dane kontaktowe w formie maszynowej: [.well-known/security.txt](.well-known/security.txt) (RFC 9116).

HEXART czyta zgłoszenia. Na etapie prototypu nie obiecuje terminu odpowiedzi ani nagród.

Zgłaszający działa w dobrej wierze, na własnej instalacji, bez dostępu do cudzych danych i systemów.

## Co jeszcze warto przeczytać

[docs/BEZPIECZENSTWO.md](docs/BEZPIECZENSTWO.md): model zagrożeń, granice działania Czujki i pięć wewnętrznych przeglądów bezpieczeństwa.

---

# Security (short, English)

Czujka 0.0.1a is a prototype (alpha). It has not been independently audited.

To report a vulnerability in Czujka, e-mail biuro@hexart.pl with the subject "Czujka: zgłoszenie luki". Include the version from `czujka version`, your operating system, steps to reproduce and the impact. Please do not disclose it publicly before a fix exists, and for 90 days at most from the report. There is no PGP key for encrypted reports yet, so do not put third-party data or secrets in a report. The machine-readable contact is in [.well-known/security.txt](.well-known/security.txt) (RFC 9116).

HEXART reads reports. At the prototype stage it promises no response time and no rewards. The reporter acts in good faith, on their own installation.

See [docs/BEZPIECZENSTWO.md](docs/BEZPIECZENSTWO.md) (in Polish) for the threat model, the limits and the five internal reviews.
