# namesur — generator permutacji adresów e-mail (OSINT)

> **Dokumentacja:** [Dokumentacja techniczna PL (ludzie + agenci AI)](DOCS.pl.md) | [Technical Reference EN](DOCS.en.md) | [English README](README.en.md)

> **UWAGA — Rate limiting i ochrona własnego IP:**  
> Narzędzie wykonuje wiele zapytań do publicznych API i serwisów. **Pierwszy skan zazwyczaj działa świetnie**, ale wielokrotne uruchamianie z tego samego adresu IP może spowodować **rate limiting (`HTTP 429`)**, znacznie gorsze lub niepełne wyniki, a nawet tymczasową blokadę/blacklistowanie IP. Przy powtórnych testach zaleca się zmianę adresu IP (np. przez zaufany **VPN** lub **proxy**), korzystanie z lokalnego cache SQLite oraz ustawianie rozsądnych limitów kandydatów.

## Instalacja (1 komenda — zalecane)

### macOS / Linux
```bash
git clone <URL_REPOZYTORIUM>
cd namesur_osint
./install.sh
```

### Windows (PowerShell)
```powershell
git clone <URL_REPOZYTORIUM>
cd namesur_osint
.\install.ps1
```

Skrypty nie używają `sudo` ani nie modyfikują systemowego Pythona. Ze względu na realne konflikty zależności (`ghunt` wymaga `httpx 0.27` i `rich 13`, podczas gdy `user-scanner` instaluje `httpx 0.28` i `rich 15`, a `maigret` inną wersję `curl-cffi`), rdzeń trafia do `.venv/`, a zewnętrzne narzędzia CLI do izolowanych środowisk `.tools/venvs/*` oraz repozytorium `.tools/GHUNT-Masscan` (z automatycznie wyłączonym modułem Google Maps).

### Minimalna instalacja bez narzędzi zewnętrznych (zero-dependency)
```bash
./install.sh --core
# lub bezpośrednio:
pip install -e .
```

### Opcje `install.sh` / `install.ps1`

| `install.sh` | `install.ps1` | Opis |
|---|---|---|
| `--full` *(domyślne)* | `-Full` | Rdzeń + `user-scanner` + `maigret` + `GHUNT-Masscan` + `PySocks` |
| `--core` | `-Core` | Wyłącznie `.venv` i rdzeń zero-dependency |
| `--dev` / `--run-tests` | `-Dev` / `-RunTests` | Dodatkowo instaluje `pytest` (i opcjonalnie uruchamia testy) |
| `--skip-ghunt` | `-SkipGhunt` | Pomija `GHUNT-Masscan` i `ghunt` |
| `--skip-maigret` | `-SkipMaigret` | Pomija `maigret` |
| `--skip-user-scanner` | `-SkipUserScanner` | Pomija `user-scanner` |
| `--no-proxy-deps` | `-NoProxyDeps` | Pomija opcjonalny pakiet `PySocks` (`socks5://`) |
| `--update` | `-Update` | Aktualizuje pakiety i wykonuje `git pull` dla `GHUNT-Masscan` |
| `--dry-run` | `-DryRun` | Wypisuje plan instalacji bez modyfikowania plików |

### Sprawdzenie instalacji i pierwszy bezpieczny test
```bash
.venv/bin/namesur --doctor
.venv/bin/namesur -f Jan -l Kowalski --preset privacy --scan-profile low --dry-run
.venv/bin/namesur --ui
```

> **Jedyny krok ręczny (dla `--check-ghunt`):** zaloguj się jednorazowo do sesji Google:  
> `.tools/venvs/ghunt-masscan/bin/ghunt login`

### Rozwiązywanie najczęstszych problemów
- **Brak `python3-venv` (Ubuntu/Debian):** `sudo apt install python3-venv`
- **Python < 3.10 na macOS:** `brew install python@3.12`
- **Brak `PySocks` przy `--proxy socks5://...`:** `.venv/bin/pip install -e '.[proxy]'` (proxy `http://`/`https://` działa bez `PySocks`).
- **Aktualizacja i konflikty:** uruchom `./install.sh --update` (nie usuwa lokalnego cache, raportów ani sesji GHunta).

### Licencje narzędzi zewnętrznych
`install.sh` / `install.ps1` instalują lub klonują osobno projekty open-source (**`maigret`**, **`user-scanner`**, **`GHUNT-Masscan` / `GHunt`**), które podlegają własnym licencjom i nie są dołączone do repozytorium.

Lekkie narzędzie CLI w Pythonie 3.10+ (wyłącznie biblioteka standardowa) do generowania, normalizacji, deduplikacji i rankowania prawdopodobnych adresów e-mail na podstawie szczątkowych danych o osobie.

## Możliwości

- **Normalizacja i transliteracja**: zamiana na małe litery, transliteracja polskich znaków (`ą→a, ć→c, ę→e, ł→l, ń→n, ó→o, ś→s, ź→z, ż→z`), normalizacja Unicode `NFKD` (`é, ü, ñ` itd.) oraz obsługa nazwisk/imion dwuczłonowych (np. `Nowak-Kowalski` → `nowakkowalski`, `nowak`, `kowalski`, `nowak-kowalski`).
- **3 poziomy generowania**:
  - `basic` — 8 najpopularniejszych schematów (`imie.nazwisko`, `imienazwisko`, `nazwisko.imie`, `i.nazwisko`, `inazwisko`, `imie.n`, `imie_nazwisko`, `imie-nazwisko`),
  - `standard` (domyślny) — powyższe z separatorami `""`, `"."`, `"_"`, `"-"`, sufiksami liczbowymi (z separatorem i bez) oraz opcjonalnym rozwijaniem roczników (`05` → `05`, `2005`; `94` → `94`, `1994`),
  - `deep` — dodatkowo słowa kluczowe, prefiksy liczbowe (`05jankowalski`), odwrócona kolejność z liczbą (`nazwisko05imie`) oraz inicjały (`jk`, `j.k`, `jk05`).
- **Reguły dostawców poczty** (włączone domyślnie, wyłączalne przez `--no-provider-rules`):
  - podstawowe reguły RFC (brak `..`, brak separatora na początku/końcu, maks. 64 znaki),
  - **Gmail** (`gmail.com`, `googlemail.com`): deduplikacja wariantów różniących się kropkami (zostawia najwyżej punktowaną formę kanoniczną, np. `jan.kowalski@gmail.com`), długość 6–30 znaków bez kropek, brak `_` i `-`,
  - **Polskie portale** (`wp.pl`, `onet.pl`, `poczta.onet.pl`, `interia.pl`, `poczta.fm`, `o2.pl`, `tlen.pl`): filtrowanie zbyt krótkich loginów i niedozwolonych znaków.
- **Presety domen**: `pl`, `global`, `all` oraz własne domeny (`-d`).
- **Ranking i ochrona przed wybuchem kombinatorycznym**: wyniki sortowane od najbardziej prawdopodobnych wzorców, domyślny limit `5000` wyników (`--limit 0` wyłącza limit).
- **Formaty wyjściowe**: `txt`, `csv`, `json` — na `stdout` lub do pliku (`-o`).

## Wymagania i uruchomienie

Wymagany jest Python 3.10 lub nowszy. Nie trzeba instalować żadnych zewnętrznych bibliotek.

Uruchamianie bezpośrednio z katalogu projektu:

```bash
python3 -m namesur --help
```

Opcjonalna instalacja w trybie edytowalnym (dodaje polecenie `namesur`):

```bash
pip install -e .
```

## Interaktywny interfejs terminalowy (TUI): `namesur --ui`

Jeśli nie chcesz pamiętać flag linii poleceń, uruchom interaktywne TUI (wyłącznie biblioteka standardowa `curses`):

```bash
python3 -m namesur --ui
# lub po instalacji `pip install -e .`:
namesur --ui
# albo bez argumentów w interaktywnym terminalu:
namesur
```

W TUI:
- nawigujesz strzałkami **↑ / ↓** (lub `j` / `k`),
- zaznaczasz moduły spacją **SPACE** (`GHUNT-Masscan`, `--leaks`, `user-scanner`, `maigret`),
- edytujesz pola tekstowe i zmieniasz wartości klawiszem **ENTER** (lub **← / →**),
- na dole widzisz **opis zaznaczonej opcji po polsku** oraz **podgląd równoważnego polecenia CLI**,
- naciskasz **`R`** (lub wybierasz `▶ URUCHOM SKAN / GENEROWANIE`), żeby uruchomić całość, a **`Q` / `ESC`**, żeby wyjść.

Klasyczny tryb pytań krok po kroku pozostaje dostępny pod flagą `-i` / `--interactive`, a wszystkie flagi CLI działają równolegle bez zmian.

## Tryb `--full-run` (wszystko naraz)

Zamiast wpisywać wszystkie flagi ręcznie, użyj jednej flagi **`--full-run`**:

```bash
python3 -m namesur -f Jan -l Kowalski -u jkow99 --full-run -o TESTS123/raport.json
```

`--full-run` automatycznie i logicznie włącza:
- `--check-ghunt` (zakres `all` — w tym `icloud.com`, `wp.pl`, `op.pl`, `onet.pl`, `interia.pl`, `o2.pl`, `tlen.pl`),
- `--leaks` (wszystkie 4 darmowe API z domyślnym hashowaniem SHA-256[:24] w LeakCheck, `--leaks-deep-limit 25`),
- `--user-scanner` (`--user-scanner-limit 25`, `--user-scanner-cross-scan`),
- `--maigret` (`--maigret-top-sites 300`, automatycznie pomijany jeśli nie podano `-u`),
- oraz bezpieczne ustawienia domyślne (jeśli ich nie nadpiszesz): `--depth deep`, `--preset all`, `--limit 50`, `--format json`.

Każdą z tych wartości możesz nadal nadpisać jawnie (np. `-d icloud.com wp.pl --limit 20 --format csv`). W interfejsie TUI (`--ui`) ten sam zestaw włącza klawisz **`F`**.

## Przykłady użycia

### Tryb interaktywny (po polsku)

Uruchomienie bez argumentów (lub z flagą `-i` / `--interactive`):

```bash
python3 -m namesur
```

### Podstawowe generowanie (polskie domeny, stdout)

```bash
python3 -m namesur -f Jan -l Kowalski
```

### Nazwisko dwuczłonowe, polskie znaki i rocznik

```bash
python3 -m namesur -f Łukasz -l Nowak-Kowalski -n 05 99 --preset pl
```

### Tryb głęboki ze słowami kluczowymi i eksportem do CSV

```bash
python3 -m namesur -f Anna Ania -l Zielińska -k warszawa kot -n 94 --depth deep --format csv -o wyniki.csv
```

### Własne domeny i format JSON

```bash
python3 -m namesur -f Marek -l Wiśniewski -d firma.pl gmail.com --format json -o raport.json
```

### Wyłączenie rozwijania roczników i reguł dostawców + własny limit

```bash
python3 -m namesur -f Jan -l Kowalski -n 05 --no-expand-years --no-provider-rules --limit 200 -q
```

Flaga `-q` (`--quiet`) ukrywa podsumowanie statystyk wypisywane na `stderr`, co ułatwia łączenie wyniku w potokach (`| grep`, przekierowanie `>`).

## Integracja z GHUNT-Masscan (opcjonalna)

Repozytorium `GHUNT-Masscan` zostało dołączone w katalogu `ghunt_masscan/` i zintegrowane przez osobny adapter [ghunt_adapter.py](namesur/ghunt_adapter.py).

- **Bez flagi `--check-ghunt` / `--verify`**: `namesur` działa dokładnie jak wcześniej — wyłącznie na bibliotece standardowej Pythona, bez ładowania adaptera ani konieczności instalacji GHunta.
- **Z flagą `--check-ghunt` (lub `--verify`)**: wygenerowane i zdeduplikowane adresy trafiają przez tymczasowy plik wejściowy do `ghunt_masscan/ghunt-masscan.py`, a wyniki są wypisywane w terminalu lub zapisywane do pliku `-o` (`txt`, `csv` lub `json`) z wyraźnym oznaczeniem statusu (`EXISTS`, `NOT_FOUND`, `ERROR`).
- **Wyłączony moduł Google Maps**: w sklonowanym `ghunt_masscan/ghunt-masscan.py` usunięto scrapowanie stron Google Maps, flagę `--no-maps-scrape`, logi oraz sekcję `maps` z wyników i dokumentacji (funkcja jest przestarzała i blokowana przez polityki Google). Sam GHunt oraz jego wewnętrzne biblioteki pozostają nienaruszone. Pozostałe informacje (m.in. Gaia ID, zdjęcie profilowe, ostatnia edycja, aktywne usługi bez Maps, Play Games, publiczny kalendarz) są nadal obsługiwane.

### Instalacja i konfiguracja GHunta

Wymagane jest jedynie zainstalowanie i jednorazowe uwierzytelnienie narzędzia [GHunt](https://github.com/mxrch/GHunt), aby polecenie `ghunt` było dostępne w `PATH`:

```bash
pip install ghunt
ghunt login
```

### Przykłady użycia z `--check-ghunt`

Domyślnie do GHunta przekazywana jest **cała wygenerowana pula domen** (`--ghunt-scope all`), w tym `gmail.com`, `icloud.com`, `me.com`, `mac.com`, `wp.pl`, `op.pl`, `onet.pl`, `interia.pl`, `o2.pl`, `tlen.pl`, `vp.pl`, `poczta.fm`, `interia.eu`, `int.pl`, `go2.pl`, `prokonto.pl`, `gazeta.pl` i pozostałe z presetów — ponieważ konto Google można założyć również na zewnętrznym adresie e-mail (np. `@icloud.com`). Aby zawęzić skan wyłącznie do domen Google (`gmail.com`, `googlemail.com`), użyj `--ghunt-scope google`.

```bash
# Sprawdzenie wszystkich domen z presetu pl (również icloud.com, wp.pl, op.pl, interia.pl...)
python3 -m namesur -f Jan -l Kowalski --preset pl --check-ghunt --limit 20 --format json -o raport_ghunt.json

# Alias --verify, zawężenie tylko do domen gmail.com/googlemail.com i zapis istniejących kont
python3 -m namesur -f Anna -l Zielińska --preset pl --verify --ghunt-scope google --ghunt-delay 3 --ghunt-only-existing --format csv -o znalezione.csv

# Sprawdzenie własnych i popularnych domen razem z iCloud
python3 -m namesur -f Jan -l Kowalski -d icloud.com wp.pl gmail.com --check-ghunt
```

Opcja jest dostępna również w trybie interaktywnym (`python3 -m namesur`) jako dodatkowe pytanie na końcu kreatora.

### Limity zapytań (rate limiting) i obsługa błędów

- Ustawiaj rozsądne opóźnienie `--ghunt-delay` (domyślnie `2.0` s) i używaj niewielkich limitów wyników (`--limit`) — zbyt szybkie lub masowe zapytania mogą skutkować limitami `HTTP 429`, CAPTCHA lub tymczasową blokadą konta/IP po stronie Google.
- Narzędzie rozpoznaje i obsługuje: brak `ghunt` w `PATH` (kod `127`), błędy sesji/tokenów wymagające `ghunt login` (kod `2`), wykryty rate limiting (kod `3` — skan zostaje zatrzymany z zapisem częściowych wyników) oraz przerwanie `Ctrl+C` (kod `130`).

## Integracja z darmowymi API wycieków i infostealerów (`--leaks`)

Flaga `--leaks` uruchamia wieloetapowy potok sprawdzania kandydatów w czterech darmowych, publicznych źródłach **bez konta, bez kluczy API i bez obsługi haseł** (narzędzie pobiera wyłącznie metadane obecności, nazwy/daty incydentów, kategorie pól i statystyki infostealerów):

1. **LeakCheck Public API** (`https://leakcheck.io/api/public`) — domyślnie wysyła obcięty hash **SHA-256 (24 znaki hex)** znormalizowanego e-maila zamiast jawnego adresu (`--leaks-no-hash` wyłącza hashowanie). Limit: 1 req/s (odstęp min. 1,1 s).
2. **XposedOrNot API** (`https://api.xposedornot.com`) — `/v1/check-email`, `/v1/breach-analytics` (ograniczony przez `--leaks-deep-limit`, domyślnie `20`) oraz lokalnie cachowany katalog `/v1/breaches`. Limit: **25 req/godz. i 100 req/dzień** na IP (śledzony trwale w lokalnym cache SQLite `~/.cache/namesur_osint/leaks_cache.sqlite3`, odstęp min. 1,1 s).
3. **Hudson Rock Cavalier v2** (`osint-tools`) — `search-by-email`, `search-by-username` (raz per unikalny nick/słowo kluczowe) oraz `search-by-domain` wyłącznie dla niemasowych domen własnych (publiczne domeny jak `gmail.com`, `wp.pl`, `onet.pl` są pomijane). Odstęp min. 0,45 s.
4. **Have I Been Pwned (HIBP)** — **wyłącznie publiczny katalog wycieków** (`/api/v3/breaches`, wymagany nagłówek `User-Agent`, cache 7 dni) do lokalnego wzbogacania opisów i deduplikacji incydentów. Endpointy płatne (`breachedaccount`) oraz hasłowe (`pwnedpasswords`, `passwords.xposedornot.com`) **nie są używane**.

### Kolejność etapów (optymalizacja pod limity)

1. **Deduplikacja kanoniczna przed siecią** (np. warianty z kropkami w `gmail.com` odpytywane są raz).
2. **Etap 0**: lokalny cache wyników i katalogi referencyjne (HIBP, XposedOrNot).
3. **Etap 1**: szybki odsiew — LeakCheck + Hudson Rock (+ GHunt, jeśli włączono `--check-ghunt`).
4. **Etap 2**: głębokie metadane XposedOrNot dla najlepiej ocenionych kandydatów w granicach budżetu 25/godz. i 100/dzień (po wyczerpaniu ustawiany jest status `skipped_quota`).
5. **Etap 3**: lokalne wzbogacenie katalogowe, deduplikacja incydentów oraz wyjaśnialny ranking (`score` 0–100, etykieta pewności, `reasons`, ostrzeżenia `anomalia_czasowa` i `kolizja_nazwiska`).

> **Uwaga:** Ranking stanowi wyłącznie **heurystyczne typowanie prawdopodobieństwa**, a nie dowód własności adresu e-mail.

### Flagi pomocnicze `--leaks`

- `--leaks-providers` — wybór źródeł (domyślnie: `leakcheck,xposedornot,hudsonrock,hibp_catalog`).
- `--leaks-no-hash` — wysyła jawny adres e-mail do LeakCheck zamiast SHA-256[:24].
- `--leaks-deep-limit N` — maks. liczba kandydatów dla `breach-analytics` w XposedOrNot (domyślnie: `20`).
- `--leaks-timeout SEK` — timeout pojedynczego zapytania HTTP (domyślnie: `15.0`).
- `--no-cache` — pomija odczyt z lokalnego cache SQLite (licznik budżetu XposedOrNot nadal jest zapisywany).

### Przykłady użycia (`--leaks` oraz `--check-ghunt --leaks`)

```bash
# Samodzielne sprawdzanie wycieków i ranking kandydatów (fikcyjne dane)
python3 -m namesur -f Jan -l Kowalski -n 1995 -d gmail.com --leaks --format json -o wycieki.json

# Wyłączenie wybranego dostawcy i eksport spłaszczonego rankingu do CSV
python3 -m namesur -f Jan -l Kowalski -d gmail.com --leaks --leaks-providers leakcheck,hudsonrock,hibp_catalog --format csv -o ranking.csv

# Połączony potok: GHUNT-Masscan (bez Google Maps) + wycieki w jednym rankingu końcowym
python3 -m namesur -f Jan -l Kowalski -d gmail.com --check-ghunt --leaks --leaks-deep-limit 10 -o pelny_raport.json
```

Opcja `--leaks` jest dostępna również jako pytanie tak/nie w trybie interaktywnym (`python3 -m namesur`).

### Atrybucje danych

- **Powered by LeakCheck** (`https://leakcheck.io`) — publiczne API metadanych wycieków.
- **Have I Been Pwned** (`https://haveibeenpwned.com`) — publiczny katalog wycieków na licencji **CC BY 4.0**.
- **XposedOrNot** (`https://xposedornot.com`) — otwarte API informacji o wyciekach.
- **Hudson Rock Cavalier** (`https://hudsonrock.com`) — publiczne endpointy statystyczne v2 `osint-tools`.

## Integracja z `user-scanner` (`--user-scanner`, tryb email-only)

Flaga `--user-scanner` uruchamia lokalnie zainstalowane narzędzie [user-scanner](https://github.com/kaifcodec/user-scanner) (przetestowane na lokalnej wersji `1.5.2.7`) przez osobny adapter [user_scanner_adapter.py](namesur/user_scanner_adapter.py) oparty wyłącznie na bibliotece standardowej (`subprocess`, `tempfile`, `sqlite3`, `json`).

- **Wyłącznie tryb e-mail (`-ef`)**: na tym etapie skanowane są wyłącznie wytypowane adresy e-mail (bez skanowania nazw użytkowników przez `-u`/`-uf`).
- **Uruchamianie na końcu lejka**: skanowanie jednego adresu w ~207 modułach e-mail generuje dużo zapytań HTTP, dlatego do `user-scanner` trafia dopiero czołówka kandydatów (domyślnie `--user-scanner-limit 15`), uszeregowana wcześniej przez wzorce, `--check-ghunt` i `--leaks` oraz zdeduplikowana kanonicznie (warianty kropek w Gmailu skanowane są raz).
- **Brak duplikacji z `--leaks`**: adapter celowo **nie przekazuje** flag `--hudson`, `--leakcheck` ani `--allow-loud` (by nie dublować zapytań z `--leaks`, nie obchodzić cache/hashowania SHA-256 i nie uruchamiać modułów wysyłających powiadomienia).
- **Obsługa promptów aktualizacji i cache**: proces uruchamiany jest z `stdin=subprocess.DEVNULL` (nie zawiesza się na monitach PyPI), pliki tymczasowe są usuwane w bloku `finally`, a wyniki trafiają do lokalnego cache `~/.cache/namesur_osint/user_scanner_cache.sqlite3`.

### Logika punktacji („konto istnieje” vs „korelacja z osobą”)

- **Malejący przyrost i twardy sufit (`max 23 pkt`)**: `user-scanner` potwierdza przede wszystkim istnienie i aktywność skrzynki (1 trafienie `+6`, 2–3 `+4`, 4–6 `+4`, 7+ `+3`, różnorodność kategorii: 2 kat. `+3`, 3+ kat. `+6`).
- **Ochrona przed błędami**: `Error`/timeout/`403` nie obniżają oceny; gdy >50% modułów zwróci błąd, ustawiana jest flaga `niepełny_skan`.
- **Kolizja nazwiska**: dla ogólnych wzorców (np. `jan.kowalski@gmail.com`) bez dodatkowych kotwic nawet duża liczba rejestracji utrzymuje flagę `kolizja_nazwiska` i nie podnosi samodzielnie pewności do `wysokie`.
- **Synergia i opcjonalny cross-scan**: dodatkowe `+5 pkt` za synergię (`>=2` kategorie + trafienie w GHunt/`--leaks`). Flaga `--user-scanner-cross-scan` (domyślnie wyłączona) włącza `--cross-scan --cross-links verified --cross-depth 1` i zapisuje odkryte nicki/adresy osobno jako `discovered_pivots` (bez pętli).

### Flagi pomocnicze `--user-scanner`

- `--user-scanner-path ŚCIEŻKA` — niestandardowa ścieżka do pliku wykonywalnego `user-scanner`.
- `--user-scanner-limit N` — maks. liczba kandydatów przekazanych do skanu (domyślnie: `15`).
- `--user-scanner-categories LISTA` — zawężenie kategorii, np. `dev,social`.
- `--user-scanner-modules LISTA` — konkretne moduły, np. `github,gitlab`.
- `--user-scanner-delay SEK` — opóźnienie `-d` (domyślnie: `0.5`).
- `--user-scanner-concurrency N` — współbieżność `-C` (domyślnie: `6`).
- `--user-scanner-timeout SEK` — timeout żądania `-t` (domyślnie: `15`).
- `--user-scanner-cross-scan` — opcjonalny cross-scan (`verified`, głębokość `1`).

### Przykłady użycia (`--user-scanner`)

```bash
# Samodzielne sprawdzenie czołówki w wybranych kategoriach (fikcyjne dane)
python3 -m namesur -f Jan -l Kowalski -d gmail.com --user-scanner --user-scanner-categories dev,social --user-scanner-limit 5 --format json -o us.json

# Pełny lejek: GHUNT-Masscan (bez Maps) + --leaks + --user-scanner w jednym rankingu
python3 -m namesur -f Jan -l Kowalski -d gmail.com --check-ghunt --leaks --user-scanner --user-scanner-limit 5 --format json -o pelny_raport.json
```

Opcja jest dostępna również w trybie interaktywnym (`python3 -m namesur`).

## Parametr `-u` / `--username` oraz opcjonalny `--maigret`

- **`-u` / `--username`** — przyjmuje jedną lub wiele nazw użytkownika (powtarzalnie `-u Wojtek123 -u nick2`, po przecinku lub po spacji). Dla każdego znormalizowanego nicku (małe litery, transliteracja PL/NFKD, zachowanie cyfr i znaków `.`, `_`, `-`) tworzy bezpośrednie kandydatury `<username>@<domena>` oznaczone jako `username_direct` (bez wybuchu kombinatorycznego) i przekazuje je do całego potoku (`--check-ghunt`, `--leaks` wraz z `search-by-username` w Hudson Rock, `--user-scanner`).
- **Działa również samodzielnie** (bez imienia i nazwiska). Krótkie lub pospolite nicki otrzymują flagę `pospolity_username`.
- **`--maigret`** — osobna, opcjonalna flaga uruchamiająca lokalnie zainstalowanego [maigret](https://github.com/soxoj/maigret) (wykryto lokalnie wersję `0.6.5` w `/opt/homebrew/bin/maigret`) przez adapter [maigret_adapter.py](namesur/maigret_adapter.py) (wyłącznie biblioteka standardowa). Samo podanie `-u` **nie uruchamia** `maigret`.
- **Mały, ograniczony wpływ na ranking (`max 8 pkt`)**: `maigret` weryfikuje *nick*, a nie *skrzynkę e-mail*, dlatego jest traktowany wyłącznie jako **pomocnicza poszlaka**. Nawet 50 znalezionych kont nie podniesie samodzielnie adresu na wysoką pewność (aktywny niepospolity nick `+2 pkt`, spójne poszlaki w metadanych: imię/nazwisko/miasto/rocznik/link do twardego sufitu `8 pkt`; pospolity nick bez korelacji `0 pkt`). Błąd lub brak wyników `maigret` nie obniża oceny. Nowe linki/nicki trafiają pasywnie do `discovered_pivots`.

### Flagi pomocnicze `--maigret`

- `--maigret-path ŚCIEŻKA` — niestandardowa ścieżka do pliku wykonywalnego `maigret`.
- `--maigret-top-sites N` — ograniczenie do N najpopularniejszych serwisów (domyślnie: `150`).
- `--maigret-timeout SEK` — timeout pojedynczego zapytania (domyślnie: `12`).
- `--maigret-save-raw` — zachowuje surowy raport JSON z `maigret` obok pliku `-o`.

### Przykłady użycia (`-u` i `--maigret`)

```bash
# Samo tworzenie bezpośrednich adresów z wielu username'ów
python3 -m namesur -u Wojtek123 -u w.kowalski99 --preset pl

# Username + pomocnicze poszlaki z lokalnego maigret (raport JSON)
python3 -m namesur -u Wojtek123 -d gmail.com icloud.com wp.pl --maigret --format json -o wojtek.json

# Pełny przebieg: imię + nazwisko + username + wszystkie integracje
python3 -m namesur -f Jan -l Kowalski -u jkow99 -d gmail.com icloud.com --check-ghunt --leaks --user-scanner --maigret --format json -o pelny_raport.json
```

W trybie interaktywnym (`python3 -m namesur`) pytanie o `maigret` pojawia się wyłącznie wtedy, gdy użytkownik podał co najmniej jeden username.

## Korelacja tożsamości (`--identity`, 6 darmowych API bez kluczy)

Moduł `--identity` działa **out of the box** (zero kont, zero kluczy API, zero plików `.env`, wyłącznie biblioteka standardowa) i pomaga odróżnić szukaną osobę od innych osób o tym samym imieniu i nazwisku:

| Źródło | Typ danych | Limity bez klucza | Specyfika |
|---|---|---|---|
| **Gravatar REST API v3** | Profil publiczny (`display_name`, `location`, `description`, `verified_accounts`) | `100 req/godz.` | Hash `SHA-256` **bez usuwania kropek** w `gmail.com` |
| **`keys.openpgp.org` (VKS v1)** | Zweryfikowany klucz OpenPGP | Konserwatywny odstęp `0.9 s` | **Opt-in weryfikacja mailowa** (mocny sygnał istnienia) |
| **`keyserver.ubuntu.com` (HKP)** | Historyczny indeks kluczy i UID-ów (`options=mr`) | Konserwatywny odstęp `1.0 s` | **Niezweryfikowany** — słabsza poszlaka, flagi `r`/`d`/`e` |
| **GitLab Public API v4** | Profile, `username`, opcjonalnie `public_email` | `60 req/godz.` | `search={email}` tylko dla wąskiej czołówki |
| **GitHub REST API** | Profile, lokalizacja, firma, `blog`, `twitter`, `email` | Core `60/godz.`, Search `10/min` | Wymagany `User-Agent`; brak `/search/code`; `noreply` odfiltrowane w `--identity-github-events` |
| **Keybase Public API (1.0)** | Profile po nicku / GitHub / Twitter / własnej domenie + `proofs_summary` | Konserwatywny odstęp `0.9 s` | Brak wyszukiwania po e-mailu; pomija domeny publiczne |

**Różnica między serwerami OpenPGP:**
- **`keys.openpgp.org`** usuwa niezweryfikowane podpisy i publikuje powiązanie adresu wyłącznie po potwierdzeniu mailowym właściciela — trafienie (`200 OK`) jest mocnym sygnałem aktywnej skrzynki.
- **`keyserver.ubuntu.com`** to historyczne archiwum HKP bez weryfikacji własności maila — służy jako pomocnicza poszlaka (starsze UID-y, daty utworzenia, powiązane adresy kierowane do `discovered_pivots`).

### Flagi pomocnicze `--identity`

- `--identity-providers LISTA` — wybór źródeł (domyślnie: `gravatar,openpgp,ubuntu_hkp,gitlab,github,keybase`).
- `--identity-email-limit N` — maks. liczba kandydatów e-mail w ścieżce per-email (domyślnie: `25`).
- `--identity-timeout SEK` — timeout pojedynczego żądania HTTP (domyślnie: `10.0`).
- `--identity-github-events` — dodatkowo sprawdza publiczne `PushEvent` dopasowanych kont GitHuba (pomija `users.noreply.github.com`).

### Przykłady użycia (`--identity`)

```bash
# Samo sprawdzenie korelacji tożsamości (fikcyjne dane)
python3 -m namesur -f Jan -l Kowalski -u Wojtek123 -d gmail.com icloud.com --identity --format json -o id.json

# Pełny zestaw integracji jedną flagą (--full-run włącza też --identity)
python3 -m namesur -f Jan -l Kowalski -u jkow99 --full-run -o TESTS123/raport.json
```

## Presety domen (`Proton`, `Tuta`, `Microsoft`, `PL`, `Global`)

Możesz podawać jeden preset albo **łączyć je przecinkiem**, np. `--preset pl,privacy,microsoft`:

| Preset | Liczba domen | Zawartość i reguły deduplikacji |
|---|---:|---|
| `pl` | 28 | `gmail.com`, `wp.pl`, `onet.pl`, `interia.pl`, `o2.pl`, `op.pl`, `icloud.com`, `poczta.onet.pl`, `onet.eu`, `vp.pl`, `tlen.pl`, `poczta.fm`, `interia.eu`, `int.pl`, `go2.pl`, `prokonto.pl`, `gazeta.pl` i inne |
| `proton` | 4 | `proton.me`, `protonmail.com`, `protonmail.ch`, `pm.me` — w kluczu deduplikacji ignoruje `.`, `-`, `_` i `+tag` w obrębie jednej domeny (**Gravatar liczy dokładny SHA-256!**) |
| `tuta` | 6 | `tuta.com`, `tuta.io`, `tutamail.com`, `tutanota.com`, `tutanota.de`, `keemail.me` — `.`, `-`, `_` są znaczące |
| `privacy` | 10 | `proton` + `tuta` |
| `microsoft` | 5 | `outlook.com`, `hotmail.com`, `live.com`, `msn.com`, `windowslive.com` — **kropki są znaczące**, usuwany jest wyłącznie `+tag` |
| `microsoft_regional` | 82 | Rozszerzony zestaw domen regionalnych (`outlook.*`, `hotmail.*`, `live.*`, plus podlista `unverified_regional`: `hotmail.pl/.pt/.ro/.rs/.ru`) — poza domyślnym `global` i `all` |
| `global` | 17 | `gmail.com`, `outlook.com`, `hotmail.com`, `live.com`, `msn.com`, `yahoo.com`, `icloud.com`, `proton` (4), `tuta` (6) |
| `all` | 44 | `pl` + `global` + `windowslive.com` (z deduplikacją) |
| `all_extended` | 126 | `all` + `microsoft_regional` (używać ostrożnie z `--limit` / `--scan-profile`) |

Aliasy losowe Proton Pass / SimpleLogin (`PROTON_ALIAS_DOMAINS`: `passmail.com`, `passmail.net`, `simplelogin.com`, `aleeas.com` itd.) są **wyłączone z domyślnych presetów** i rozpoznawane wyłącznie pomocniczo lub przy jawnym `-d`. Domeny Proton, Tuta i Microsoft są automatycznie pomijane w `Hudson Rock search-by-domain`, `Keybase domain=` oraz domyślnym `--check-ghunt`.

## Tryby szerokości/głębokości (`--scan-profile`), `--dry-run` i limity API

Wszystkie limity zdefiniowano w jednym miejscu ([config.py](namesur/config.py)) i zweryfikowano **2026-12-30**:

| API | Zweryfikowany limit bez klucza (per IP) | Status |
|---|---|---|
| **XposedOrNot** | `~2 req/s`, **`25/godz.`**, **`100/dzień`** | Potwierdzone (xposedornot.com) |
| **LeakCheck Public** | **`1 req/s`** | Potwierdzone |
| **Gravatar v3** | **`100/godz.`** (Profiles API) | Potwierdzone (gravatar.com) |
| **GitLab REST v4** | **`60/godz.`** | Potwierdzone (gitlab.com) |
| **GitHub REST** | Core **`60/godz.`**, Search **`10/min`** | Potwierdzone (github.com) |
| **Hudson Rock v2 / VKS / HKP / Keybase** | Brak oficjalnego SLA | Konserwatywne odstępy (`0.45–1.0 s`) |

Profile `--scan-profile`:
- **`low`** — szybki rekonesans (`depth=basic`, lokalnie `100`, `--leaks` `15`, XON `10/3`, `--identity` `10`, `user-scanner` `5`, `maigret` `100`).
- **`medium`** *(domyślny)* — zrównoważony lejek (`depth=standard`, lokalnie `500`, `--leaks` `50`, XON `18/8`, `--identity` `25`, `user-scanner` `15`, `maigret` `150`).
- **`high`** — szeroki skan (`depth=deep`, lokalnie `2500`, `--leaks` `180`, XON `25/15`, `--identity` `80`, `user-scanner` `30`, `maigret` `300`).
- **`max`** — pełny zakres z twardym rate limiterem i kolejką (`depth=deep`, lokalnie `10000`, `user-scanner` `50` + `cross-scan`, `maigret` `500`).

Flaga **`--dry-run`** wypisuje sam plan zapytań, szacowany czas i ostrzeżenia budżetowe (0 zapytań sieciowych).

## Pojedyncze opcjonalne proxy (`--proxy`)

Flaga `--proxy <url>` kieruje ruch przez **jedno** proxy (np. `http://127.0.0.1:8080`, `https://...`, `socks5h://127.0.0.1:1080`). Bez flagi respektowane są standardowe zmienne `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`. Proxy `http://`/`https://` działa na bibliotece standardowej; `socks5://`/`socks5h://` wymaga opcjonalnego pakietu `pip install PySocks`. Narzędzie **nie implementuje rotacji wielu proxy**.

```bash
# Plan budżetu dla domen prywatnościowych (zero ruchu sieciowego)
python3 -m namesur -f Jan -l Kowalski --preset privacy --scan-profile low --leaks --identity --dry-run

# Łączenie presetów domenowych z domyślnym profilem medium
python3 -m namesur -f Jan -l Kowalski --preset pl,proton,tuta,microsoft --scan-profile medium --leaks

# Szeroki skan przez pojedyncze proxy HTTP
python3 -m namesur -f Jan -l Kowalski -u jkow99 --scan-profile high --leaks --identity --proxy http://127.0.0.1:8080 -o raport.json
```

## Odpowiedzialne i legalne użycie

Narzędzie jest przeznaczone **wyłącznie do autoryzowanych badań bezpieczeństwa, testów w kontrolowanych warunkach oraz celów edukacyjnych**. Nie obsługuje, nie pobiera ani nie sprawdza haseł. Nie używaj go do weryfikowania ani gromadzenia danych o osobach bez odpowiedniej podstawy prawnej lub wyraźnej zgody.

## Struktura projektu

```text
namesur_osint/
├── namesur/
│   ├── __init__.py      # Wersja i publiczne eksporty pakietu
│   ├── __main__.py      # Uruchamianie przez `python3 -m namesur`
│   ├── models.py        # Dataclasses i wyliczenia (DepthLevel, OutputFormat itp.)
│   ├── normalize.py     # Transliteracja PL, NFKD, rozbijanie członów, rozwijanie roczników
│   ├── config.py        # Centralne limity API, profile skanu (low/medium/high/max) i dry-run
│   ├── proxy.py         # Pojedyncze opcjonalne proxy (HTTP/HTTPS + opcjonalne PySocks)
│   ├── mx.py            # Opcjonalny sprawdzacz rekordów MX (dns.google, tryb sieciowy)
│   ├── domains.py       # Presety domen (pl, global, privacy, proton, tuta, microsoft*)
│   ├── providers.py     # Reguły RFC, Gmail (deduplikacja kropek) i polskie portale
│   ├── generator.py     # Wzorce basic/standard/deep, ranking, deduplikacja i limit
│   ├── formatters.py    # Eksport do TXT, CSV i JSON
│   ├── ghunt_adapter.py # Opcjonalny adapter do GHUNT-Masscan (leniwie ładowany)
│   ├── user_scanner_adapter.py # Opcjonalny adapter CLI do user-scanner (email-only)
│   ├── maigret_adapter.py # Opcjonalny adapter CLI do maigret (pomocnicza poszlaka)
│   ├── tui.py           # Interaktywny interfejs terminalowy (curses TUI, --ui)
│   ├── identity/        # Korelacja tożsamości (--identity: 6 bezkluczowych API)
│   ├── leaks/           # Opcjonalny podsystem --leaks (4 publiczne API, cache, scoring)
│   │   ├── cache.py     # Cache SQLite + trwały budżet rolling-window XposedOrNot
│   │   ├── enricher.py  # Wzbogacanie katalogowe HIBP/XON i deduplikacja incydentów
│   │   ├── formatters.py# Eksport TXT/CSV/JSON i podsumowanie w terminalu
│   │   ├── http_client.py # Klient urllib z rate limiterem i retry 502/503
│   │   ├── models.py    # Dataclasses raportu i konfiguracji
│   │   ├── pipeline.py  # Wieloetapowy lejek (dedup -> katalogi -> API -> scoring)
│   │   ├── providers.py # LeakCheck, XposedOrNot, Hudson Rock v2, HIBP catalog
│   │   └── scoring.py   # Wyjaśnialny silnik typowania i heurystyk logicznych
│   ├── free_apis/       # Opcjonalna warstwa 33 darmowych API z kluczem (--need-api-free)
│   │   ├── registry.py  # Rejestr 33 usług, limitów, ToS i linków rejestracji
│   │   ├── keys.py      # Parser/zapisywacz .env (chmod 0600), kreator i weryfikacja
│   │   ├── cache.py     # SQLite cache oraz liczniki rolling + jednorazowe
│   │   ├── http_client.py # Klient urllib z gzip, retry 502/503 i maskowaniem kluczy
│   │   ├── providers_core_serp.py # Kategoria A (4) i D (3) + ekstraktor dorkingu
│   │   ├── providers_leaks.py     # Kategoria B (6), bez haseł i hashy
│   │   ├── providers_b2b.py       # Kategoria C (12), ochrona catch-all i pul startowych
│   │   ├── providers_infra.py     # Kategoria E (8, w tym CEIDG v2 i GUS REGON SOAP)
│   │   └── pipeline.py  # 4-etapowy lejek, scoring bez podwójnego liczenia i raport
│   └── cli.py           # Parser argparse, tryb interaktywny, zapis do pliku/stdout
├── ghunt_masscan/       # Sklonowane repozytorium GHUNT-Masscan (bez modułu Google Maps)
├── tests/
│   ├── test_namesur.py  # Testy generatora, dostawców, CLI i GHUNT-Masscan
│   ├── test_leaks.py    # Testy z mockami dla 4 API wycieków, cache i scoringu
│   ├── test_user_scanner.py # Testy z mockami dla integracji z user-scanner
│   ├── test_maigret.py  # Testy dla -u/--username oraz integracji z maigret
│   ├── test_tui.py      # Testy interfejsu TUI (--ui) i mapowania na flagi CLI
│   ├── test_identity.py # Testy z mockami dla 6 API tożsamości i scoringu
│   ├── test_domains_profiles_proxy.py # Testy Proton/Tuta/Microsoft, profili, dry-run i proxy
│   └── test_free_apis.py # Testy z mockami dla 33 API (--need-api-free)
├── .env.example         # Kompletny szablon wszystkich 33 zmiennych API
├── pyproject.toml       # Metadane projektu i punkt wejścia `namesur`
└── README.md
```

## Opcjonalne darmowe klucze API (`--need-api-free`)

Warstwa `--need-api-free` jest w 100% opcjonalna i oparta wyłącznie na bibliotece standardowej Pythona 3.10+. Bez tej flagi narzędzie działa nadal w trybie *zero-config*.

### Szybki start

```bash
# 1. Sprawdź status wszystkich 33 usług (klucze zawsze zamaskowane)
python3 -m namesur --keys-status

# 2. Uruchom interaktywny kreator dodawania kluczy (chmod 0600, poza repo)
python3 -m namesur --configure-keys

# 3. Opcjonalnie zweryfikuj skonfigurowane klucze (wyłącznie darmowe endpointy)
python3 -m namesur --verify-keys

# 4. Uruchom skan z aktywnymi kluczami
python3 -m namesur -f Jan -l Kowalski -d acme.pl --need-api-free -o TESTS123/api.json

# 5. Tryb skryptowy/CI z oszczędzaniem jednorazowych pul kredytów
python3 -m namesur -f Jan -l Kowalski --need-api-free --skip-one-time-credits --non-interactive

# 6. Tylko wybrane usługi
python3 -m namesur -f Jan -l Kowalski --need-api-free --need-api-free-providers github,tavily,hunter
```

Priorytet wczytywania kluczy: `--keys-file` > zmienne środowiskowe procesu > lokalny `.env` (ignorowany przez git) > `~/.config/namesur_osint/api_keys.env` (Windows: `%APPDATA%\namesur_osint\api_keys.env`). Gotowy szablon znajduje się w `.env.example`.

### Kompletna tabela 33 usług (stan zweryfikowany: 2026-12-30)

| ID | Kat | Zmienne `.env` | Typ limitu | Limit / uwagi ToS | Rejestracja |
|---|---|---|---|---|---|
| `github` | A | `GITHUB_TOKEN` | `recurring` | 5000/h (Core), 30/min (Search), `/search/code` + GraphQL | https://github.com/settings/tokens |
| `gitlab` | A | `GITLAB_TOKEN` | `recurring` | 5000/h (burst ~100/min) | https://gitlab.com/-/user_settings/personal_access_tokens |
| `gravatar` | A | `GRAVATAR_API_KEY` | `recurring` | 1000/h + `registration_date`, `interests`, `gallery` | https://gravatar.com/developers |
| `stackexchange` | A | `STACKEXCHANGE_API_KEY` | `recurring` | 10 000/dzień (gzip) | https://stackapps.com/apps/oauth/register |
| `hudsonrock_v3` | B | `HUDSONROCK_API_KEY` | `manual_approval` | Wymaga maila służbowego; zastępuje v2 gdy aktywny | https://www.hudsonrock.com/free-tools |
| `enzoic` | B | `ENZOIC_API_KEY`, `ENZOIC_API_SECRET` | `one_time_starter` | 2000 wywołań Startup (bez Cleartext Credentials!) | https://www.enzoic.com/developers/ |
| `ransomware_live` | B | `RANSOMWARE_LIVE_API_KEY` | `recurring` | 60/min, 500k/mies.; tylko domeny firmowe, zakaz kontaktu | https://www.ransomware.live/my |
| `leak_lookup` | B | `LEAK_LOOKUP_API_KEY` | `recurring` | 10/dzień, 5/min; puste `[]` = trafienie; tylko zgoda | https://leak-lookup.com/register |
| `intelx` | B | `INTELX_API_KEY` | `recurring` | 50/dzień; na Free tylko pastes/archiwa/WHOIS | https://intelx.io/signup |
| `breachdirectory` | B | `BREACHDIRECTORY_RAPIDAPI_KEY` | `recurring` | 10/mies. (cap top 1–2; usuwa hasła i hashe!) | https://rapidapi.com/rohan-patra/api/breachdirectory |
| `emailrep` | C | `EMAILREP_API_KEY` | `recurring` | 250/mies. Community | https://emailrep.io/key |
| `abstract_email` | C | `ABSTRACT_EMAIL_API_KEY` | `one_time_starter` | 100 jednorazowo na start, 3 req/s | https://app.abstractapi.com/users/signup |
| `hunter` | C | `HUNTER_API_KEY` | `recurring` | 50/mies.; tylko domeny firmowe | https://hunter.io/users/sign_up |
| `snov` | C | `SNOV_CLIENT_ID`, `SNOV_CLIENT_SECRET` | `recurring` | 50/mies. (OAuth 2.0 `client_credentials`) | https://app.snov.io/register |
| `tomba` | C | `TOMBA_API_KEY`, `TOMBA_API_SECRET` | `recurring` | 25/30 dni; tylko domeny firmowe | https://app.tomba.io/auth/register |
| `zerobounce` | C | `ZEROBOUNCE_API_KEY` | `recurring` | 100/mies. (kaskada SMTP + catch-all) | https://www.zerobounce.net/members/signin |
| `bouncer` | C | `BOUNCER_API_KEY` | `recurring` | 100/mies. (fallback w kaskadzie) | https://app.usebouncer.com/signup |
| `mailboxlayer` | C | `MAILBOXLAYER_API_KEY` | `recurring` | 100/mies. (fallback w kaskadzie) | https://mailboxlayer.com/product |
| `pdl` | C | `PDL_API_KEY` | `recurring` | 100/mies. (obfuskowane `True/False` -> max +3 pkt) | https://dashboard.peopledatalabs.com/signup |
| `apollo` | C | `APOLLO_API_KEY` | `recurring` | ~75/mies. (900/rok); 403 -> `plan_restricted` | https://app.apollo.io/#/signup |
| `lusha` | C | `LUSHA_API_KEY` | `recurring` | 40/mies. (40/min, 100/dzień) | https://www.lusha.com/pricing/ |
| `rocketreach` | C | `ROCKETREACH_API_KEY` | `one_time_starter` | ~5 lookupów! Wyłączone w `low`, max 1 w reszcie | https://rocketreach.co/signup |
| `tavily` | D | `TAVILY_API_KEY` | `recurring` | 1000/mies. (basic = 1 kredyt) | https://app.tavily.com/ |
| `serpapi` | D | `SERPAPI_API_KEY` | `recurring` | 250/mies., 50/godz. | https://serpapi.com/users/sign_up |
| `serper` | D | `SERPER_API_KEY` | `one_time_starter` | 2500 jednorazowo na start | https://serper.dev/signup |
| `whoisfreaks` | E | `WHOISFREAKS_API_KEY` | `one_time_starter` | 500 jednorazowo; tylko domeny firmowe | https://whoisfreaks.com/register |
| `whoisxml` | E | `WHOISXML_API_KEY` | `one_time_starter` | 500 jednorazowo; fallback WhoisFreaks | https://user.whoisxmlapi.com/signup |
| `securitytrails` | E | `SECURITYTRAILS_API_KEY` | `recurring` | 50/mies.; subdomeny domen firmowych | https://securitytrails.com/app/signup |
| `shodan` | E | `SHODAN_API_KEY` | `recurring` | 100/mies., ~1/s; DNS/MX domeny | https://account.shodan.io/register |
| `virustotal` | E | `VIRUSTOTAL_API_KEY` | `recurring` | 4/min, 500/dzień — **wyłącznie niekomercyjnie!** | https://www.virustotal.com/gui/join-us |
| `urlscan` | E | `URLSCAN_API_KEY` | `recurring` | ~500/dzień; ślady domeny firmowej | https://urlscan.io/user/signup |
| `ceidg` | E | `CEIDG_API_KEY` | `recurring` | Polski rejestr JDG (JWT Bearer; NIP/nazwa) | https://dane.biznes.gov.pl/ |
| `gus_regon` | E | `GUS_REGON_API_KEY` | `recurring` | Polski rejestr SOAP/XML (wymaga NIP/REGON) | https://api.stat.gov.pl/Home/RegonApi |

### Wykluczone usługi płatne / zamknięte
LeakRadar, OathNet, WhiteIntel, DeHashed, Snusbase, HIBP `/breachedaccount`, Brave Search API (wymaga karty), Google Custom Search JSON API (zamknięte dla nowych rejestracji).

### Uwagi prawne i bezpieczeństwa
- **Brak haseł:** żadne API ani parser nie przetwarza ani nie zapisuje haseł w postaci jawnej ani hashy haseł (wszystkie takie pola są odrzucane natychmiast).
- **VirusTotal:** regulamin publicznego API zabrania użytku komercyjnego.
- **Ransomware.live PRO:** zakaz kontaktu/marketingu wobec ofiar oraz publikacji surowych danych.
- **Leak-Lookup:** wyłącznie dane własne lub za pisemną zgodą.

## Lokalny interfejs webowy (`--web-gui`)

Interfejs webowy działa lokalnie na `127.0.0.1` **bez panelu logowania**, bez Reacta/Node.js/CDN-ów i bez dodatkowych pakietów (wyłącznie biblioteka standardowa Pythona 3.10+ oraz czysty HTML/CSS/JS).

```bash
# Uruchomienie i automatyczne otwarcie przeglądarki (domyślnie port 8765 lub najbliższy wolny)
python3 -m namesur --web-gui

# Własny port i bez automatycznego otwierania karty
python3 -m namesur --web-gui --web-port 9000 --no-open-browser
```

### Klasyfikacja domen: `--popular-only`, `pl_popular`, `popular`

Aby nie marnować limitów API i czasu na rzadkie lub historyczne domeny (np. `amorki.pl`, `buziaczek.pl`, `gazeta.pl`, `go2.pl`, `int.pl`, `vp.pl`, `neostrada.pl`), użyj flagi **`--popular-only`** albo dedykowanego presetu:
- **`-p pl_popular`** (10 domen): `gmail.com`, `wp.pl`, `onet.pl`, `interia.pl`, `o2.pl`, `op.pl`, `icloud.com`, `poczta.onet.pl`, `onet.eu`, `tlen.pl`.
- **`-p popular`** (16 domen): `pl_popular` + `outlook.com`, `hotmail.com`, `live.com`, `yahoo.com`, `proton.me`, `protonmail.com`.
- **`--popular-only`** działa z dowolnym presetem (np. `--full-run --popular-only` lub `-p pl --popular-only`) i zachowuje własne/firmowe domeny podane przez `-d`.

Dostępne widoki:
- **Skaner** — formularz danych, presety domen, profil `low`/`medium`/`high`/`max`, przełączniki modułów (`GHUNT-Masscan`, `--leaks`, `--user-scanner`, `--maigret`, `--identity`, `--need-api-free`), `Dry-run`, start/stop oraz podgląd logów na żywo przez SSE.
- **Wyniki** — wyszukiwanie, filtry, sortowanie, kompaktowa macierz dowodów (`adres × źródło`), szuflada szczegółów z uzasadnieniem, osobne zakładki (Kontekst firmowy, Maigret, Dorking, `discovered_pivots` z przyciskiem *„Dodaj do formularza”*), eksport `JSON`/`CSV`/`TXT` oraz historia ostatnich sesji.
- **Klucze API** — podgląd zamaskowanych kluczy 33 usług, zapis (`0600`) / usuwanie oraz testowanie aktywnych kluczy.
- **Diagnostyka** — lokalny status `--doctor` (offline) z kopiowalnymi komendami naprawczymi.

## Tryb v2: Sprawdzanie jednego adresu e-mail (`--email`)

W odróżnieniu od trybu **v1** (zgadywanie i typowanie kandydatów na podstawie imienia, nazwiska, nicku), tryb **v2** przyjmuje **jeden znany adres e-mail**, pomija generator permutacji i uruchamia wszystkie włączone źródła, tworząc spójny raport ekspozycji, rejestracji i śladów publicznych (**wyłącznie metadane — bez haseł, hashy, cookies i surowych logów**).

```bash
# Pełny bezpieczny zestaw bezkluczowy (wycieki + identity + user-scanner + GHunt dla Google/Workspace + opcjonalny maigret)
python3 -m namesur --email jan.kowalski@gmail.com

# Podgląd planu (dry-run, zero zapytań do API wycieków/profili)
python3 -m namesur --email jan@firma.pl --dry-run

# Z dodatkowymi skonfigurowanymi kluczami API i ochroną pul jednorazowych
python3 -m namesur --email jan@firma.pl --need-api-free --skip-one-time-credits -o TESTS123/raport_v2.json

# Wyłączenie wybranego modułu lub derivacji nicku
python3 -m namesur --email jan@firma.pl --no-maigret --no-derive-username --max-pivots 2

# Płatny opt-in: DeHashed API v2 (wyłącznie po e-mailu; wymaga DEHASHED_API_KEY)
python3 -m namesur --email jan@firma.pl --dehashed -o TESTS123/dehashed_v2.json
```

Tryb v2 jest także w pełni dostępny w **`--web-gui`** (przełącznik *„Sprawdź konkretny e-mail (v2)”* w widoku **Skaner** oraz dedykowany widok **Dossier** w zakładce **Wyniki** z osią czasu wycieków, rejestracjami, profilami, pivotami i eksportem `JSON`/`CSV`/`TXT`).

## Uruchamianie testów

```bash
python3 -m unittest discover -s tests -v
```
