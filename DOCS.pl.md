# namesur — Dokumentacja techniczna (PL, dla ludzi i agentów AI)

> **Wersja:** `1.0.0` | **Python:** `3.10+` (rdzeń: 100% biblioteka standardowa, `dependencies = []`) | **EN:** [DOCS.en.md](DOCS.en.md) | **Przegląd:** [README.md](README.md)

Dokument zawiera kompletny, deterministyczny kontrakt CLI, presety, profile, kody wyjścia, schematy JSON i reguły bezpieczeństwa — gotowy do bezpośredniego parsowania przez lokalnego agenta AI lub użycia przez człowieka.

## 1. Wybór trybu pracy (reguła decyzyjna)

| Cel | Tryb | Komenda startowa |
|---|---|---|
| Nie znasz maila (masz imię / nazwisko / nick / słowa kluczowe) | **v1 (generator + ranker)** | `python3 -m namesur -f Jan -l Kowalski -u nick99 --full-run --popular-only -o raport.json` |
| Znasz konkretny adres e-mail (audyt / ekspozycja / rejestracje) | **v2 (dossier 1 adresu)** | `python3 -m namesur --email jan@domena.pl -o dossier.json` |
| Podgląd planu i budżetów bez zapytań sieciowych | **Dry-run** | dodaj `--dry-run` do v1 lub v2 |
| Diagnostyka lokalnych zależności (offline) | **Doctor** | `python3 -m namesur --doctor` |
| Interfejs przeglądarkowy bez logowania (`127.0.0.1`) | **Web UI** | `python3 -m namesur --web-gui` |
| Interfejs terminalowy (`curses`) | **TUI** | `python3 -m namesur --ui` |
| Zarządzanie kluczami darmowych API (33 usługi) | **Keys** | `python3 -m namesur --keys-status` / `--configure-keys` / `--verify-keys` |

**Zasada rozłączności:** nie wolno łączyć `--email` (v2) z `-f/--first` ani `-l/--last` (v1) — CLI zwraca kod wyjścia `2`.

## 2. Kody wyjścia (`exit codes`)

| Kod | Znaczenie |
|---:|---|
| `0` | Sukces |
| `1` | Błąd zapisu pliku lub błąd integracji `GHUNT-Masscan` |
| `2` | Błąd walidacji argumentów/proxy, mieszanie trybów v1/v2 lub `--need-api-free --non-interactive` przy `0` skonfigurowanych kluczach |
| `127` | Brak zainstalowanej binarki `ghunt` / `ghunt-masscan.py` (gdy aktywny był wyłącznie `--check-ghunt`) |
| `130` | Przerwanie przez użytkownika (`Ctrl+C`) |

## 3. Reguły bezpieczeństwa i danych (twarde ograniczenia)

- **Zero haseł:** narzędzie nigdy nie pobiera, nie przechowuje ani nie zwraca jawnych haseł, hashy haseł, cookies, tokenów sesji ani surowych logów infostealerów (pola takie są usuwane rekurencyjnie w parserach).
- **Brak wycieków sekretów:** klucze API z `.env` / `~/.config/namesur_osint/api_keys.env` (`chmod 0600`) są maskowane w `--keys-status` i redagowane w błędach oraz raportach.
- **Nie mylić błędów z brakiem trafień:** każdy dostawca zwraca jawny status (`hit`, `not_found`, `error`, `rate_limited`, `skipped_quota`, `missing_key`, `plan_restricted`, `skipped_public_domain`, `skipped_one_time`, `disabled`).
- **Rate limiting:** pierwsze uruchomienie z danego IP działa najlepiej. Powtarzane skany wywołują HTTP 429 (`XposedOrNot`, `Hudson Rock`, `GitLab`). Przy częstszych testach zmieniaj IP (VPN / pojedyncze `--proxy`) i korzystaj z cache SQLite (`~/.cache/namesur_osint/`).
- **Zasady specyficzne dla dostawców:**
  - `gmail.com`: ignoruje kropki i `+tag` w kluczu kanonicznym, **wyjątek: Gravatar** (hash `SHA-256` zależy od kropek!).
  - `proton.me`, `protonmail.com`, `protonmail.ch`, `pm.me`: ignorują `.`, `-`, `_`, `+tag` (wyjątek: Gravatar).
  - `tuta.*` i `microsoft` (`outlook.com`, `hotmail.com`, `live.com`, …): kropki są znaczące (`microsoft` usuwa tylko `+tag`).
  - Domeny publiczne (`ALL_PUBLIC_EMAIL_DOMAINS`): zapytania domenowe (`Hudson Rock domain`, `Keybase domain`, `Ransomware.live`, `WHOIS`, `SecurityTrails`, `Shodan`, `VT`, `URLScan`, `Hunter`/`Snov`/`Tomba`/`Apollo`/`Lusha`/`RocketReach`) są **automatycznie pomijane**.

## 4. Kompletna tabela flag CLI (76 opcji / 89 aliasów)

### 4.1 Dane wejściowe i generator (v1)
| Flaga | Typ / wybór | Domyślnie | Opis |
|---|---|---|---|
| `-f`, `--first` | `str+` | `[]` | Imiona / zdrobnienia / pseudonimy |
| `-l`, `--last` | `str+` | `[]` | Nazwiska (obsługuje dwuczłonowe z `-`) |
| `-k`, `--keywords` | `str+` | `[]` | Słowa kluczowe (miasto, firma, hobby; w v2: opcjonalny NIP/REGON dla CEIDG/GUS) |
| `-n`, `--numbers` | `str+` | `[]` | Liczby i roczniki (np. `05 94 2005`) |
| `-u`, `--username` | `str+` (powtarzalna) | `[]` | Bezpośrednie `<nick>@<domena>` (`pattern_type=username_direct`) |
| `-d`, `--domains` | `str+` | `[]` | Własne/firmowe domeny |
| `-p`, `--preset` | `str` (rozdziel. `,`) | `pl` (bez `-d`) | Preset domen (lista w sekcji 5) |
| `--popular-only` | flaga | `False` | Tylko 16 najpopularniejszych domen + domeny firmowe z `-d` |
| `--scan-profile` | `low\|medium\|high\|max` | `medium` | Profil budżetu i limitów (sekcja 6) |
| `--dry-run` | flaga | `False` | Tylko plan i estymacja budżetu (zero zapytań do API wycieków/profili) |
| `--proxy` | `URL` | `None` | Pojedyncze proxy `http://`, `https://`, `socks5://`, `socks5h://` (bez rotacji) |
| `--depth` | `basic\|standard\|deep` | `standard` | Głębokość permutacji |
| `--no-expand-years` | flaga | `False` | Wyłącza rozwijanie `05 -> 2005`, `94 -> 1994` |
| `--no-provider-rules` | flaga | `False` | Wyłącza reguły dostawców (deduplikacja kropek Gmail itd.) |
| `--limit` | `int` | `5000` | Maks. liczba adresów wyjściowych (`0` = bez limitu) |
| `--format` | `txt\|csv\|json\|html` | `txt` (`json` w v2 / `--full-run`) | Format wyjściowy |
| `--no-html` | flaga | `False` | Wyłącza automatyczny zapis jednoplikowego raportu HTML w `reports/` |
| `--html-dir` | `katalog` | `reports` | Katalog docelowy dla domyślnych raportów HTML |

### 4.2 Wyjście, interfejsy i tryby
| Flaga | Typ / wybór | Domyślnie | Opis |
|---|---|---|---|
| `-o`, `--output` | `ścieżka` | `stdout` | Plik wyjściowy |
| `--doctor` | flaga | `False` | Lokalna diagnostyka offline |
| `--web-gui` | flaga | `False` | Lokalny serwer Web UI na `127.0.0.1` (bez logowania) |
| `--web-port` | `int` | `8765` | Preferowany port Web UI |
| `--no-open-browser` | flaga | `False` | Nie otwieraj karty przeglądarki przy `--web-gui` |
| `--full-run` | flaga | `False` | Preset v1: włącza GHunt, `--leaks`, `--identity`, `--user-scanner` (`limit=25`, `cross-scan`), `--maigret` (`top-sites=300`), `depth=deep`, `preset=all`, `limit=50`, `format=json` (jawne flagi nadpisują!) |
| `--ui`, `--tui` | flaga | `False` | Interaktywny interfejs terminalowy `curses` |
| `-i`, `--interactive` | flaga | `False` | Kreator tekstowy pytań po polsku (wybór v1 / v2) |
| `-q`, `--quiet` | flaga | `False` | Ukrywa statystyki i podsumowania na `stderr` |
| `--pl` | flaga | `False` | Przełącza wyjście terminala i podsumowania na język polski (**domyślny język to angielski**) |
| `-h`, `--help` | flaga | — | Pomoc CLI |
| `--version` | flaga | — | Wersja narzędzia (`1.0.0`) |

### 4.3 GHUNT-Masscan (Google Maps trwale wyłączony)
| Flaga | Typ / wybór | Domyślnie | Opis |
|---|---|---|---|
| `--check-ghunt`, `--verify` | flaga | `False` | Uruchamia GHUNT-Masscan (w v2 wymusza też dla domen nie-Google) |
| `--ghunt-scope` | `all\|google` | `all` | `all` sprawdza też iCloud/WP/Onet/Interia/o2/Tlen (konta Google na obcych mailach) |
| `--ghunt-delay` | `float` | `2.0` | Odstęp między zapytaniami (sekundy) |
| `--ghunt-timeout` | `int` | `60` | Limit czasu na 1 adres (sekundy) |
| `--ghunt-only-existing` | flaga | `False` | Zwraca tylko konta `EXISTS` |

### 4.4 Wycieki bez kluczy (`--leaks`)
| Flaga | Typ / wybór | Domyślnie | Opis |
|---|---|---|---|
| `--leaks` | flaga | `False` | LeakCheck Public, XposedOrNot, Hudson Rock v2, katalog HIBP |
| `--leaks-providers` | `str` (rozdziel. `,`) | `leakcheck,xposedornot,hudsonrock,hibp_catalog` | Aktywne źródła wycieków |
| `--leaks-no-hash` | flaga | `False` | Wyłącza domyślne hashowanie `SHA-256[:24]` w LeakCheck |
| `--leaks-deep-limit` | `int` | `20` | Maks. liczba kandydatów dla `XposedOrNot /v1/breach-analytics` |
| `--leaks-timeout` | `float` | `15.0` | Timeout zapytania HTTP (sekundy) |
| `--no-cache` | flaga | `False` | Pomija odczyt cache SQLite (budżet XON nadal śledzony) |

### 4.5 `user-scanner` (`email-only`, bez `--hudson`/`--leakcheck`)
| Flaga | Typ / wybór | Domyślnie | Opis |
|---|---|---|---|
| `--user-scanner` | flaga | `False` | Weryfikuje rejestracje czołówki e-maili |
| `--user-scanner-path` | `ścieżka` | auto | Własna ścieżka do binarki |
| `--user-scanner-limit` | `int` | `15` | Maks. liczba adresów przekazanych do skanu |
| `--user-scanner-categories` | `str` (rozdziel. `,`) | `""` | Zawężenie kategorii (np. `dev,social`) |
| `--user-scanner-modules` | `str` (rozdziel. `,`) | `""` | Lista konkretnych modułów (np. `github,gitlab`) |
| `--user-scanner-delay` | `float` | `0.5` | Odstęp między zapytaniami (`-d`) |
| `--user-scanner-concurrency` | `int` (`1..500`) | `6` | Współbieżność (`-C`) |
| `--user-scanner-timeout` | `int` | `15` | Timeout pojedynczego żądania (`-t`) |
| `--user-scanner-cross-scan` | flaga | `False` | Włącza `--cross-scan --cross-links verified --cross-depth 1` |

*Wskazówka dla agentów AI:* przy `user-scanner-limit 25` i `cross-scan` proces może przekroczyć timeout `300s`. Jeśli priorytetem jest szybki i pełny JSON z `user-scanner`, użyj `--user-scanner-limit 8` (lub trybu v2, który skanuje `1` adres w ~1 min).

### 4.6 `maigret` (pomocnicze poszlaki dla username'ów)
| Flaga | Typ | Domyślnie | Opis |
|---|---|---|---|
| `--maigret` | flaga | `False` | Skanuje nicki z `-u` (lub w v2 z `derived_username`/pivotów) |
| `--maigret-path` | `ścieżka` | auto | Własna ścieżka do binarki |
| `--maigret-top-sites` | `int` | `150` | Liczba najpopularniejszych serwisów |
| `--maigret-timeout` | `int` | `12` | Timeout pojedynczego zapytania |
| `--maigret-save-raw` | flaga | `False` | Zachowuje surowy JSON obok pliku `-o` |

### 4.7 Korelacja tożsamości bez kluczy (`--identity`)
| Flaga | Typ | Domyślnie | Opis |
|---|---|---|---|
| `--identity` | flaga | `False` | Gravatar v3, `keys.openpgp.org`, Ubuntu HKP, GitLab v4, GitHub REST, Keybase 1.0 |
| `--identity-providers` | `str` (rozdziel. `,`) | wszystkie 6 | Filtr źródeł tożsamości |
| `--identity-email-limit` | `int` | `25` | Maks. kandydatów e-mail |
| `--identity-timeout` | `float` | `10.0` | Timeout HTTP (sekundy) |
| `--identity-github-events` | flaga | `False` | Sprawdza ostatnie publiczne `PushEvent` GitHuba (pomija `noreply`) |

### 4.8 Darmowe klucze API (33 usługi, `--need-api-free`)
| Flaga | Typ | Domyślnie | Opis |
|---|---|---|---|
| `--need-api-free` | flaga | `False` | Uruchamia skonfigurowane usługi z 33 darmowych API z kluczem |
| `--need-api-free-providers` | `str` (rozdziel. `,`) | wszystkie | Filtr usług (np. `github,tavily,hunter`) |
| `--configure-keys` | flaga | `False` | Interaktywny kreator zapisu kluczy (`chmod 0600`) |
| `--keys-status` | flaga | `False` | Tabela wszystkich 33 usług (zamaskowane wartości) |
| `--verify-keys` | flaga | `False` | Test kluczy wyłącznie darmowymi endpointami status/account |
| `--non-interactive` | flaga | `False` | Bez pytań TTY (wymagane w skryptach i agentach AI!) |
| `--keys-file` | `ścieżka` | `None` | Własny plik `.env` (najwyższy priorytet) |
| `--skip-one-time-credits` | flaga | `False` | Pomija usługi z jednorazową pulą (`enzoic`, `abstract_email`, `rocketreach`, `serper`, `whoisfreaks`, `whoisxml`) |

### 4.9 Tryb v2 (pojedynczy adres e-mail, `--email`)
| Flaga | Typ | Domyślnie | Opis |
|---|---|---|---|
| `--email` | `str` | `None` | Aktywuje tryb v2 (pomija generator permutacji) |
| `--all-free` | flaga | `False` | Alias potwierdzający pełny zestaw bezkluczowy |
| `--no-ghunt` / `--no-user-scanner` / `--no-maigret` / `--no-leaks` / `--no-identity` | flagi | `False` | Wyłącza pojedynczy moduł w v2 |
| `--derive-username` / `--no-derive-username` | flagi | `True` | Wyprowadza bezpieczny nick z części lokalnej (pomija `info`, `admin`, `kontakt`, `jan`, `<4` znaki, aliasy Proton Pass) |
| `--max-pivots` | `int` | `3` | Maks. liczba nicków/pivotów sprawdzanych w 2. płytkim kroku (bez rekurencji) |

### 4.10 Płatny opt-in: DeHashed API v2 (`--dehashed`)
| Flaga | Zmienna `.env` | Endpoint | Opis |
|---|---|---|---|
| `--dehashed` | `DEHASHED_API_KEY` | `POST https://api.dehashed.com/v2/search` (`Dehashed-Api-Key`) | Pełny zrzut metadanych **wyłącznie po adresie e-mail** (bez username'ów; plan płatny, poza `--need-api-free` i `--full-run`). Pola `password` i `hashed_password` są usuwane w parserze (`has_password` / `has_hashed_password`). |

## 5. Presety domen (`-p`)

| Preset | Liczba | Zawartość |
|---|---:|---|
| `pl_popular` | 10 | `gmail.com`, `wp.pl`, `onet.pl`, `interia.pl`, `o2.pl`, `op.pl`, `icloud.com`, `poczta.onet.pl`, `onet.eu`, `tlen.pl` |
| `popular` | 16 | `pl_popular` + `outlook.com`, `hotmail.com`, `live.com`, `yahoo.com`, `proton.me`, `protonmail.com` |
| `pl` | 28 | `pl_popular` + 18 rzadszych/historycznych (`vp.pl`, `poczta.fm`, `interia.eu`, `int.pl`, `go2.pl`, `prokonto.pl`, `gazeta.pl`, `amorki.pl`, `buziaczek.pl`, `neostrada.pl`, …) |
| `proton` | 4 | `proton.me`, `protonmail.com`, `protonmail.ch`, `pm.me` |
| `tuta` | 6 | `tuta.com`, `tuta.io`, `tutamail.com`, `tutanota.com`, `tutanota.de`, `keemail.me` |
| `privacy` | 10 | `proton` + `tuta` |
| `microsoft` | 5 | `outlook.com`, `hotmail.com`, `live.com`, `msn.com`, `windowslive.com` |
| `microsoft_regional` | 82 | Regionalne domeny Outlook/Hotmail/Live + 5 `unverified_regional` |
| `global` | 17 | Główne domeny międzynarodowe (bez `microsoft_regional`) |
| `all` | 44 | `pl` + `global` + `windowslive.com` |
| `all_extended` | 126 | `all` + `microsoft_regional` |

## 6. Profile skanowania (`--scan-profile`)

| Profil | Domyślna `depth` | `local_limit` | `leaks_limit` | `xon_check` / `deep` | `identity` / `gitlab` | `user-scanner` (`cross`) | `maigret top` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `low` | `basic` | 100 | 15 | 10 / 3 | 10 / 5 | 5 (`False`) | 100 |
| `medium` | `standard` | 500 | 50 | 18 / 8 | 25 / 8 | 15 (`False`) | 150 |
| `high` | `deep` | 2500 | 180 | 25 / 15 | 80 / 20 | 30 (`False`) | 300 |
| `max` | `deep` | 10000 | 10000 | 100 / 25 | 200 / 60 | 50 (`True`) | 500 |

## 7. Schematy wyjściowe JSON (dla parserów i agentów AI)

### Tryb v1 (`results[]` — ranking kandydatów)
```json
{
  "metadata": { "candidates_input": 50, "candidates_unique": 50, "catalogs": {}, "xposedornot_budget": {} },
  "warnings": [],
  "results": [
    {
      "email": "example@gmail.com",
      "score": 78,
      "confidence": "wysokie | średnie | niskie | brak_sygnałów | nie_sprawdzono",
      "reasons": ["..."],
      "provider_statuses": { "leakcheck": "hit", "ghunt": "hit" },
      "breaches": [{ "name": "...", "date": "2020-05", "sources": ["leakcheck"], "data_classes": [] }],
      "infostealer": { "email_hit": false, "email_status": "not_found" },
      "ghunt_summary": { "status": "EXISTS", "exists": true },
      "user_scanner": { "status": "ok", "registered_count": 0, "hits": [] },
      "identity": { "score_delta": 0, "gravatar": {}, "openpgp_vks": {}, "ubuntu_hkp": {} },
      "free_apis": null,
      "flags": []
    }
  ],
  "maigret": { "status": "ok", "usernames": {} },
  "identity_summary": { "discovered_pivots": [] },
  "free_api_results": null
}
```

### Tryb v2 (`mode: "single_email"` — pełne dossier 1 adresu)
```json
{
  "mode": "single_email",
  "email": "jan.kowalski@example.com",
  "canonical_email": "jan.kowalski@example.com",
  "provider_family": "google",
  "domain_mx": { "has_mx": true, "is_google_workspace": true, "provider_hint": "Google / Google Workspace" },
  "assessment": {
    "existence_status": "potwierdzone_wysoko | prawdopodobne | brak_sygnałów | niedostarczalny | niepełny_skan",
    "existence_reasons": [],
    "exposure_risk": "wysokie | średnie | niskie | brak_trafień | nie_sprawdzono",
    "breach_count": 1,
    "pastes_count": 0,
    "infostealer_hit": false,
    "date_span": "2020-05",
    "data_categories": [],
    "identity_summary": { "hard_matches": [], "soft_clues": [] }
  },
  "breach_timeline": [],
  "infostealer_summary": {},
  "registrations": { "registered_sites": [], "categories": {}, "ghunt": {} },
  "identity_profiles": { "hard_matches": [], "soft_clues": [], "profiles": {} },
  "dorking_hits": { "emails": [], "results": [] },
  "domain_context": {},
  "maigret_hints": { "status": "ok", "by_username": {} },
  "discovered_pivots": [{ "type": "email|handle|link|domain", "value": "...", "source": "..." }],
  "provider_statuses": {},
  "raw_api_data": {},
  "warnings": []
}
```

## 8. Ścieżki plików lokalnych i cache
- Klucze API użytkownika: `~/.config/namesur_osint/api_keys.env` (Windows: `%APPDATA%\namesur_osint\api_keys.env`), szablon: `.env.example`.
- Cache SQLite: `~/.cache/namesur_osint/` (wycieki, tożsamość, `user-scanner`, `maigret`, `free_api_cache.sqlite3`, sesje Web UI `web_sessions/`).
- Sklonowany `GHUNT-Masscan`: `ghunt_masscan/` lub `.tools/GHUNT-Masscan/` (z wyłączonym modułem Google Maps).

## 9. Gotowe receptury (copy-paste dla agenta AI)
```bash
# 1. Diagnostyka offline przed uruchomieniem
python3 -m namesur --doctor

# 2. v1: szybki, popularne domeny, bez kluczy, pełny JSON
python3 -m namesur -f Jan -l Kowalski -u jkow99 --full-run --popular-only --limit 60 --user-scanner-limit 8 --non-interactive -o out_v1.json

# 3. v2: sprawdzenie jednego znanego adresu (bez kluczy)
python3 -m namesur --email jan.kowalski@gmail.com --non-interactive -o out_v2.json

# 4. v2: z kluczami API i ochroną pul jednorazowych
python3 -m namesur --email jan@firma.pl --need-api-free --skip-one-time-credits --non-interactive -o out_v2_api.json

# 5. Podgląd planu (dry-run, zero zapytań sieciowych)
python3 -m namesur --email jan@firma.pl --dry-run
```
