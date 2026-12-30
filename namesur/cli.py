"""Interfejs linii poleceń (CLI) oraz tryb interaktywny w języku polskim."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from namesur import __version__
from namesur.config import SCAN_PROFILES, estimate_scan_plan, format_scan_plan
from namesur.domains import DOMAIN_PRESETS, filter_popular_domains, resolve_domains
from namesur.formatters import format_result
from namesur.generator import estimate_candidates, generate_emails
from namesur.models import DepthLevel, GenerationInput, OutputFormat, RATE_LIMIT_NOTICE, get_rate_limit_notice
from namesur.i18n import resolve_initial_lang, tr
from namesur import term
from namesur.normalize import split_raw_values
from namesur.proxy import ProxyConfigurationError, get_effective_proxy, validate_proxy_url

_LARGE_ESTIMATE_THRESHOLD = 50_000


def build_parser() -> argparse.ArgumentParser:
    """Buduje parser argumentów CLI."""
    parser = argparse.ArgumentParser(
        prog="namesur",
        description=(
            "Narzędzie OSINT do generowania prawdopodobnych permutacji adresów e-mail "
            "na podstawie szczątkowych danych o osobie."
        ),
        epilog=(
            "Przykłady:\n"
            "  namesur --ui\n"
            "  namesur -f Jan -l Kowalski\n"
            "  namesur -f Jan -l Kowalski -u jkow99 --full-run -o TESTS123/raport.json\n"
            "  namesur -u Wojtek123 -u w.kowalski99 --preset pl\n"
            "  namesur -u Wojtek123 --maigret --format json -o wojtek.json\n"
            "  namesur --interactive\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "-f",
        "--first",
        nargs="+",
        default=[],
        metavar="IMIĘ",
        help="Imiona, zdrobnienia lub pseudonimy (np. Jan Janek lub Jan,Janek).",
    )
    parser.add_argument(
        "-l",
        "--last",
        nargs="+",
        default=[],
        metavar="NAZWISKO",
        help="Nazwiska, również dwuczłonowe (np. Nowak-Kowalski).",
    )
    parser.add_argument(
        "-k",
        "--keywords",
        nargs="+",
        default=[],
        metavar="SŁOWO",
        help="Dodatkowe słowa kluczowe: miasto, ksywa, firma, hobby (używane w trybie deep).",
    )
    parser.add_argument(
        "-n",
        "--numbers",
        nargs="+",
        default=[],
        metavar="LICZBA",
        help="Liczby i fragmenty dat (np. 05 2005 94 12).",
    )
    parser.add_argument(
        "-u",
        "--username",
        action="append",
        nargs="+",
        default=[],
        metavar="NICK",
        help=(
            "Nazwy użytkownika do bezpośredniego tworzenia <username>@<domena> "
            "(można powtarzać: -u Wojtek123 -u nick2 albo oddzielać przecinkiem/spacją)."
        ),
    )
    parser.add_argument(
        "-d",
        "--domains",
        nargs="+",
        default=[],
        metavar="DOMENA",
        help="Własne domeny docelowe (np. gmail.com firma.pl). Nadpisuje preset, jeśli nie podano -p.",
    )
    parser.add_argument(
        "-p",
        "--preset",
        default=None,
        metavar="PRESET",
        help=(
            "Preset domen (można łączyć przecinkiem, np. pl_popular,privacy): "
            f"{', '.join(DOMAIN_PRESETS.keys())} (domyślnie: pl, gdy nie podano -d)."
        ),
    )
    parser.add_argument(
        "--popular-only",
        action="store_true",
        help=(
            "Sprawdzaj wyłącznie najpopularniejsze domeny (gmail.com, wp.pl, onet.pl, interia.pl, "
            "o2.pl, op.pl, icloud.com, poczta.onet.pl, onet.eu, tlen.pl oraz główne globalne: "
            "outlook.com, hotmail.com, live.com, yahoo.com, proton.me, protonmail.com). "
            "Pomija rzadkie typu gazeta.pl, go2.pl, int.pl, vp.pl, amorki.pl, buziaczek.pl."
        ),
    )
    parser.add_argument(
        "--scan-profile",
        choices=tuple(SCAN_PROFILES.keys()),
        default="medium",
        help="Profil szerokości/głębokości skanu dopasowany do limitów API: low, medium, high, max (domyślnie: medium).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Pokaż plan skanu, liczbę zapytań i estymację budżetu bez wysyłania żądań sieciowych.",
    )
    parser.add_argument(
        "--proxy",
        default=None,
        metavar="URL",
        help="Pojedyncze opcjonalne proxy (http://, https://, socks5://, socks5h://). Bez rotacji IP.",
    )
    parser.add_argument(
        "--depth",
        choices=tuple(level.value for level in DepthLevel),
        default=DepthLevel.STANDARD.value,
        help="Poziom szczegółowości generowania (domyślnie: standard).",
    )
    parser.add_argument(
        "--no-expand-years",
        action="store_true",
        help="Wyłącz rozwijanie dwu- i czterocyfrowych roczników (np. 05 -> 2005).",
    )
    parser.add_argument(
        "--no-provider-rules",
        action="store_true",
        help="Wyłącz reguły specyficzne dla dostawców (np. ignorowanie kropek w Gmailu, limity długości).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=5000,
        metavar="N",
        help="Maksymalna liczba wyjściowych adresów; 0 = bez limitu (domyślnie: 5000).",
    )
    parser.add_argument(
        "--format",
        choices=tuple(fmt.value for fmt in OutputFormat),
        default=OutputFormat.TXT.value,
        help="Format wyjściowy: txt, csv, json lub html (domyślnie: txt).",
    )
    parser.add_argument(
        "--no-html",
        action="store_true",
        help="Wyłącz domyślne automatyczne zapisywanie raportu HTML w folderze reports/.",
    )
    parser.add_argument(
        "--html-dir",
        default="reports",
        metavar="KATALOG",
        help="Katalog domyślnych raportów HTML (domyślnie: reports).",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="PLIK",
        help="Ścieżka pliku wyjściowego (bez tej flagi wyniki trafiają na stdout).",
    )
    parser.add_argument(
        "--doctor",
        action="store_true",
        help="Sprawdź lokalne środowisko, zależności i status wszystkich integracji (offline, bez skanów).",
    )
    parser.add_argument(
        "--web-gui",
        action="store_true",
        help="Uruchom lokalny interfejs webowy (127.0.0.1, bez logowania, wyłącznie stdlib).",
    )
    parser.add_argument(
        "--web-port",
        type=int,
        default=8765,
        metavar="PORT",
        help="Preferowany port serwera Web UI (domyślnie: 8765; jeśli zajęty, wybiera najbliższy wolny).",
    )
    parser.add_argument(
        "--no-open-browser",
        action="store_true",
        help="Nie otwieraj automatycznie karty przeglądarki przy uruchomieniu --web-gui.",
    )
    parser.add_argument(
        "--full-run",
        action="store_true",
        help=(
            "Uruchom pełny, maksymalny przebieg logiczny: włącza --check-ghunt, --leaks, "
            "--identity, --user-scanner (z cross-scan verified) oraz --maigret (jeśli podano -u), "
            "a domyślnie ustawia --depth deep, --preset all, --limit 50 i --format json. "
            "Jawnie podane flagi mają pierwszeństwo."
        ),
    )
    parser.add_argument(
        "--ui",
        "--tui",
        dest="ui",
        action="store_true",
        help="Uruchom interaktywny interfejs terminalowy (TUI) z zaznaczaniem opcji i opisami.",
    )
    parser.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help="Uruchom klasyczny kreator pytań po polsku.",
    )
    parser.add_argument(
        "--check-ghunt",
        "--verify",
        dest="check_ghunt",
        action="store_true",
        help="Przekaż wygenerowane adresy do GHUNT-Masscan (z wyłączonym modułem Google Maps).",
    )
    parser.add_argument(
        "--ghunt-scope",
        choices=("all", "google"),
        default="all",
        help=(
            "Zakres adresów dla GHunt: all = wszystkie domeny (również icloud.com, wp.pl, op.pl, "
            "onet.pl, interia.pl, o2.pl, tlen.pl — bo konto Google można założyć na zewnętrznym mailu) "
            "lub google = wyłącznie gmail.com/googlemail.com (domyślnie: all)."
        ),
    )
    parser.add_argument(
        "--ghunt-delay",
        type=float,
        default=2.0,
        metavar="SEK",
        help="Opóźnienie między zapytaniami GHunt w sekundach — ochrona przed rate limitingiem (domyślnie: 2.0).",
    )
    parser.add_argument(
        "--ghunt-timeout",
        type=int,
        default=60,
        metavar="SEK",
        help="Limit czasu na sprawdzenie jednego adresu przez GHunt (domyślnie: 60).",
    )
    parser.add_argument(
        "--ghunt-only-existing",
        action="store_true",
        help="Zapisz/wyświetl w wynikach GHunt tylko istniejące konta Google.",
    )
    parser.add_argument(
        "--leaks",
        action="store_true",
        help="Sprawdź kandydatów w darmowych publicznych API wycieków i infostealerów (bez haseł i kluczy).",
    )
    parser.add_argument(
        "--leaks-providers",
        default="leakcheck,xposedornot,hudsonrock,hibp_catalog",
        metavar="LISTA",
        help="Aktywne źródła wycieków oddzielone przecinkiem (domyślnie: wszystkie cztery).",
    )
    parser.add_argument(
        "--leaks-no-hash",
        action="store_true",
        help="Wyłącz domyślne hashowanie SHA-256[:24] w LeakCheck (wysyłaj jawny adres e-mail).",
    )
    parser.add_argument(
        "--leaks-deep-limit",
        type=int,
        default=20,
        metavar="N",
        help="Maks. liczba kandydatów dla zapytania breach-analytics w XposedOrNot (domyślnie: 20).",
    )
    parser.add_argument(
        "--leaks-timeout",
        type=float,
        default=15.0,
        metavar="SEK",
        help="Timeout pojedynczego zapytania HTTP w trybie --leaks (domyślnie: 15.0).",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Pomiń odczyt z lokalnego cache SQLite (budżet XposedOrNot nadal jest śledzony).",
    )
    parser.add_argument(
        "--user-scanner",
        action="store_true",
        help="Zweryfikuj czołówkę kandydatów e-mail lokalnym narzędziem user-scanner (tryb email-only).",
    )
    parser.add_argument(
        "--user-scanner-path",
        default=None,
        metavar="ŚCIEŻKA",
        help="Niestandardowa ścieżka do binarki user-scanner (domyślnie: wyszukiwanie w PATH).",
    )
    parser.add_argument(
        "--user-scanner-limit",
        type=int,
        default=15,
        metavar="N",
        help="Maks. liczba najlepiej rokujących adresów przekazanych do user-scanner (domyślnie: 15).",
    )
    parser.add_argument(
        "--user-scanner-categories",
        default="",
        metavar="LISTA",
        help="Zawężenie kategorii e-mail w user-scanner (np. dev,social).",
    )
    parser.add_argument(
        "--user-scanner-modules",
        default="",
        metavar="LISTA",
        help="Konkretna lista modułów e-mail w user-scanner (np. github,gitlab).",
    )
    parser.add_argument(
        "--user-scanner-delay",
        type=float,
        default=0.5,
        metavar="SEK",
        help="Opóźnienie między zapytaniami w user-scanner (-d; domyślnie: 0.5).",
    )
    parser.add_argument(
        "--user-scanner-concurrency",
        type=int,
        default=6,
        metavar="N",
        help="Limit współbieżności w user-scanner (-C; domyślnie: 6).",
    )
    parser.add_argument(
        "--user-scanner-timeout",
        type=int,
        default=15,
        metavar="SEK",
        help="Timeout pojedynczego żądania w user-scanner (-t; domyślnie: 15).",
    )
    parser.add_argument(
        "--user-scanner-cross-scan",
        action="store_true",
        help="Włącz --cross-scan --cross-links verified --cross-depth 1 w user-scanner (domyślnie wyłączone).",
    )
    parser.add_argument(
        "--maigret",
        action="store_true",
        help="Uruchom lokalne narzędzie maigret jako pomocniczą poszlakę dla podanych username'ów (-u).",
    )
    parser.add_argument(
        "--maigret-path",
        default=None,
        metavar="ŚCIEŻKA",
        help="Niestandardowa ścieżka do binarki maigret (domyślnie: PATH i typowe ścieżki macOS).",
    )
    parser.add_argument(
        "--maigret-top-sites",
        type=int,
        default=150,
        metavar="N",
        help="Liczba najpopularniejszych serwisów w maigret (--top-sites; domyślnie: 150).",
    )
    parser.add_argument(
        "--maigret-timeout",
        type=int,
        default=12,
        metavar="SEK",
        help="Timeout pojedynczego zapytania w maigret (--timeout; domyślnie: 12).",
    )
    parser.add_argument(
        "--maigret-save-raw",
        action="store_true",
        help="Zachowaj surowy raport JSON z maigret obok pliku wyjściowego (-o).",
    )
    parser.add_argument(
        "--identity",
        action="store_true",
        help=(
            "Korelacja tożsamości przez 6 bezkluczowych publicznych API "
            "(Gravatar v3, keys.openpgp.org, Ubuntu HKP, GitLab, GitHub, Keybase)."
        ),
    )
    parser.add_argument(
        "--identity-providers",
        default="gravatar,openpgp,ubuntu_hkp,gitlab,github,keybase",
        metavar="LISTA",
        help="Aktywne źródła tożsamości oddzielone przecinkiem (domyślnie: wszystkie 6).",
    )
    parser.add_argument(
        "--identity-email-limit",
        type=int,
        default=25,
        metavar="N",
        help="Maks. liczba kandydatów e-mail kierowana do sprawdzeń per e-mail (domyślnie: 25).",
    )
    parser.add_argument(
        "--identity-timeout",
        type=float,
        default=10.0,
        metavar="SEK",
        help="Timeout pojedynczego zapytania HTTP w trybie --identity (domyślnie: 10.0).",
    )
    parser.add_argument(
        "--identity-github-events",
        action="store_true",
        help="Pobierz ostatnie publiczne zdarzenia PushEvent GitHuba dla dopasowanych kont (domyślnie wyłączone).",
    )
    parser.add_argument(
        "--need-api-free",
        action="store_true",
        help="Uruchom skonfigurowane integracje z 33 opcjonalnych darmowych API wymagających klucza.",
    )
    parser.add_argument(
        "--need-api-free-providers",
        default="",
        metavar="LISTA",
        help="Opcjonalny filtr usług dla --need-api-free (np. github,tavily,hunter).",
    )
    parser.add_argument(
        "--configure-keys",
        action="store_true",
        help="Uruchom interaktywny kreator dodawania/edycji/usuwania kluczy API (bez skanowania).",
    )
    parser.add_argument(
        "--keys-status",
        action="store_true",
        help="Pokaż tabelę statusu wszystkich 33 kluczy API (zamaskowanych).",
    )
    parser.add_argument(
        "--verify-keys",
        action="store_true",
        help="Przetestuj poprawność skonfigurowanych kluczy darmowymi endpointami status/account.",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Nie zatrzymuj się na pytaniach o brakujące klucze API (dla skryptów/CI).",
    )
    parser.add_argument(
        "--keys-file",
        default=None,
        metavar="ŚCIEŻKA",
        help="Własna ścieżka pliku .env z kluczami API (najwyższy priorytet wczytywania).",
    )
    parser.add_argument(
        "--skip-one-time-credits",
        action="store_true",
        help="Pomiń usługi z jednorazową pulą kredytów startowych (one_time_starter).",
    )
    parser.add_argument(
        "--dehashed",
        action="store_true",
        help=(
            "Płatny opt-in: pobierz pełny zrzut metadanych z DeHashed API v2 (POST /v2/search) "
            "wyłącznie dla adresów e-mail (bez username'ów; wymaga DEHASHED_API_KEY). "
            "Pola password i hashed_password są usuwane w parserze."
        ),
    )
    parser.add_argument(
        "--email",
        default=None,
        metavar="ADRES",
        help="Tryb v2: kompleksowe sprawdzenie jednego konkretnego adresu e-mail (pomija generator permutacji).",
    )
    parser.add_argument(
        "--all-free",
        action="store_true",
        help="W trybie v2 (--email): włącza wszystkie bezkluczowe moduły (domyślnie aktywne).",
    )
    parser.add_argument("--no-ghunt", action="store_true", help="W trybie v2 (--email): wyłącz GHUNT-Masscan.")
    parser.add_argument("--no-user-scanner", action="store_true", help="W trybie v2 (--email): wyłącz user-scanner.")
    parser.add_argument("--no-maigret", action="store_true", help="W trybie v2 (--email): wyłącz maigret.")
    parser.add_argument("--no-leaks", action="store_true", help="W trybie v2 (--email): wyłącz --leaks.")
    parser.add_argument("--no-identity", action="store_true", help="W trybie v2 (--email): wyłącz --identity.")
    parser.add_argument(
        "--derive-username",
        dest="derive_username",
        action="store_true",
        default=True,
        help="W trybie v2 (--email): używaj części lokalnej jako pomocniczego nicku (domyślnie włączone).",
    )
    parser.add_argument(
        "--no-derive-username",
        dest="derive_username",
        action="store_false",
        help="W trybie v2 (--email): wyłącz automatyczne wyprowadzanie nicku z części lokalnej.",
    )
    parser.add_argument(
        "--max-pivots",
        type=int,
        default=3,
        metavar="N",
        help="W trybie v2 (--email): maks. liczba nicków/pivotów sprawdzanych w 2. płytkim kroku (domyślnie: 3).",
    )
    parser.add_argument(
        "--pl",
        action="store_true",
        help="Switch interface and output summaries to Polish (default language is English).",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Ukryj podsumowanie statystyk i wskazówki na stderr.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    return parser


def _prompt_list(prompt: str) -> list[str]:
    """Pyta użytkownika o listę wartości rozdzielonych spacją lub przecinkiem."""
    raw = input(prompt).strip()
    if not raw:
        return []
    values: list[str] = []
    for chunk in split_raw_values([raw]):
        values.extend(part for part in chunk.split() if part)
    return values


def _prompt_choice(prompt: str, valid: Sequence[str], default: str) -> str:
    """Pyta użytkownika o wybór jednej z dozwolonych opcji."""
    valid_lower = {item.lower(): item for item in valid}
    while True:
        raw = input(prompt).strip().lower()
        if not raw:
            return default
        if raw in valid_lower:
            return valid_lower[raw]
        print(f"Nieprawidłowy wybór. Dostępne opcje: {', '.join(valid)}.", file=sys.stderr)


def _prompt_yes_no(prompt: str, default: bool = True) -> bool:
    """Pyta użytkownika o potwierdzenie (T/n lub t/N)."""
    while True:
        raw = input(prompt).strip().lower()
        if not raw:
            return default
        if raw in {"t", "tak", "y", "yes"}:
            return True
        if raw in {"n", "nie", "no"}:
            return False
        print("Wpisz 't' (tak) lub 'n' (nie).", file=sys.stderr)


def _prompt_int(prompt: str, default: int) -> int:
    """Pyta użytkownika o nieujemną liczbę całkowitą."""
    while True:
        raw = input(prompt).strip()
        if not raw:
            return default
        try:
            value = int(raw)
        except ValueError:
            print("Podaj liczbę całkowitą.", file=sys.stderr)
            continue
        if value < 0:
            print("Liczba nie może być ujemna.", file=sys.stderr)
            continue
        return value


def _prompt_float(prompt: str, default: float) -> float:
    """Pyta użytkownika o nieujemną liczbę zmiennoprzecinkową."""
    while True:
        raw = input(prompt).strip().replace(",", ".")
        if not raw:
            return default
        try:
            value = float(raw)
        except ValueError:
            print("Podaj liczbę (np. 2.0).", file=sys.stderr)
            continue
        if value < 0:
            print("Liczba nie może być ujemna.", file=sys.stderr)
            continue
        return value


def _run_interactive_wizard() -> tuple[
    GenerationInput,
    OutputFormat,
    str | None,
    dict[str, object] | None,
    dict[str, object] | None,
    dict[str, object] | None,
    dict[str, object] | None,
    dict[str, object] | None,
    dict[str, object] | None,
]:
    """Przeprowadza użytkownika przez kreator danych wejściowych po polsku."""
    print("=== namesur — generator permutacji e-mail (tryb interaktywny) ===")
    print(f"\n{RATE_LIMIT_NOTICE}\n")
    mode_choice = _prompt_choice(
        "Tryb: [1] Szukaj maila (v1) / [2] Sprawdź jeden adres e-mail (v2) [domyślnie: 1]: ",
        valid=("1", "2"),
        default="1",
    )
    if mode_choice == "2":
        raw_email = input("Podaj dokładny adres e-mail do sprawdzenia: ").strip()
        use_free_api = _prompt_yes_no("Dołączyć skonfigurowane klucze API (--need-api-free)? [t/N]: ", default=False)
        fmt_v2 = _prompt_choice("Format wyjścia [json / csv / txt] (domyślnie: json): ", valid=("json", "csv", "txt"), default="json")
        out_v2 = input("Plik wyjściowy [Enter = stdout]: ").strip() or None
        argv_v2 = ["--email", raw_email, "--format", fmt_v2]
        if use_free_api:
            argv_v2.append("--need-api-free")
        if out_v2:
            argv_v2.extend(["-o", out_v2])
        raise SystemExit(main(argv_v2))
    print("Wiele wartości możesz oddzielać przecinkiem lub spacją. Enter pomija opcjonalne pola.\n")

    first_names = _prompt_list("Imiona / zdrobnienia / nicki: ")
    last_names = _prompt_list("Nazwiska (obsługuje dwuczłonowe z myślnikiem): ")
    usernames = _prompt_list("Nazwy użytkownika (-u, np. Wojtek123, nick2) [opcjonalne]: ")
    keywords = _prompt_list("Dodatkowe słowa kluczowe (miasto, firma, hobby) [opcjonalne]: ")
    numbers = _prompt_list("Liczby / roczniki / fragmenty dat (np. 05 94 2005) [opcjonalne]: ")

    preset_options = (*DOMAIN_PRESETS.keys(), "custom")
    preset_choice = _prompt_choice(
        f"Domeny — preset [{' / '.join(preset_options)}] (domyślnie: pl): ",
        valid=preset_options,
        default="pl",
    )
    if preset_choice == "custom":
        custom = _prompt_list("Podaj własne domeny (np. firma.pl gmail.com): ")
        domains = resolve_domains(custom_domains=custom)
    else:
        domains = resolve_domains(preset=preset_choice)

    depth_str = _prompt_choice(
        "Poziom głębokości [basic / standard / deep] (domyślnie: standard): ",
        valid=("basic", "standard", "deep"),
        default="standard",
    )
    depth = DepthLevel(depth_str)

    expand_years = _prompt_yes_no("Rozwijać dwucyfrowe roczniki (np. 05 -> 2005)? [T/n]: ", default=True)
    validate_providers = _prompt_yes_no(
        "Stosować reguły dostawców (np. deduplikacja kropek w Gmailu)? [T/n]: ",
        default=True,
    )
    limit = _prompt_int("Limit wyników (0 = bez limitu, domyślnie: 5000): ", default=5000)

    fmt_str = _prompt_choice(
        "Format wyjścia [txt / csv / json] (domyślnie: txt): ",
        valid=("txt", "csv", "json"),
        default="txt",
    )
    output_format = OutputFormat(fmt_str)

    output_path_raw = input("Plik wyjściowy [Enter = wypisz na ekran]: ").strip()
    output_path = output_path_raw or None

    ghunt_config: dict[str, object] | None = None
    run_ghunt = _prompt_yes_no(
        "Uruchomić sprawdzanie wygenerowanych adresów przez GHUNT-Masscan (bez Google Maps)? [t/N]: ",
        default=False,
    )
    if run_ghunt:
        ghunt_scope = _prompt_choice(
            "Zakres GHunt — wszystkie domeny (w tym iCloud/WP/Onet/Interia/o2) czy tylko Google? [all / google] (domyślnie: all): ",
            valid=("all", "google"),
            default="all",
        )
        ghunt_delay = _prompt_float(
            "Opóźnienie między zapytaniami GHunt w sekundach (domyślnie: 2.0): ",
            default=2.0,
        )
        ghunt_only_existing = _prompt_yes_no(
            "Zwracać tylko istniejące konta Google? [t/N]: ",
            default=False,
        )
        ghunt_config = {
            "scope": ghunt_scope,
            "delay": ghunt_delay,
            "timeout": 60,
            "only_existing": ghunt_only_existing,
        }

    run_leaks = _prompt_yes_no(
        "Uruchomić sprawdzanie w darmowych API wycieków i infostealerów (--leaks)? [t/N]: ",
        default=False,
    )
    leaks_config: dict[str, object] | None = None
    if run_leaks:
        leaks_config = {
            "providers": "leakcheck,xposedornot,hudsonrock,hibp_catalog",
            "use_hash": True,
            "deep_limit": 20,
            "timeout": 15.0,
            "use_cache": True,
        }

    run_user_scanner = _prompt_yes_no(
        "Uruchomić weryfikację czołówki e-maili przez lokalny user-scanner (mail-only)? [t/N]: ",
        default=False,
    )
    us_config: dict[str, object] | None = None
    if run_user_scanner:
        us_config = {
            "binary_path": None,
            "limit": 15,
            "categories": (),
            "modules": (),
            "delay": 0.5,
            "concurrency": 6,
            "request_timeout": 15,
            "cross_scan": False,
            "use_cache": True,
        }

    maigret_config: dict[str, object] | None = None
    if usernames:
        run_maigret = _prompt_yes_no(
            "Uruchomić lokalnego maigret jako dodatkową poszlakę dla podanych username'ów? [t/N]: ",
            default=False,
        )
        if run_maigret:
            maigret_config = {
                "binary_path": None,
                "top_sites": 150,
                "request_timeout": 12,
                "save_raw": False,
                "use_cache": True,
            }

    run_identity = _prompt_yes_no(
        "Uruchomić korelację tożsamości (--identity: Gravatar/PGP/HKP/GitLab/GitHub/Keybase)? [t/N]: ",
        default=False,
    )
    identity_config: dict[str, object] | None = None
    if run_identity:
        identity_config = {
            "providers": "gravatar,openpgp,ubuntu_hkp,gitlab,github,keybase",
            "email_limit": 25,
            "timeout": 10.0,
            "github_events": False,
            "use_cache": True,
        }

    from namesur.free_apis.keys import load_api_keys
    from namesur.free_apis.registry import API_SERVICES

    _ks = load_api_keys()
    _cfg_cnt = len(_ks.configured_services())
    run_free_apis = _prompt_yes_no(
        f"Uruchomić darmowe klucze API (--need-api-free, skonfigurowano {_cfg_cnt}/{len(API_SERVICES)})? [t/N]: ",
        default=False,
    )
    free_api_config: dict[str, object] | None = None
    if run_free_apis:
        free_api_config = {
            "providers": "",
            "keys_file": None,
            "non_interactive": False,
            "skip_one_time_credits": False,
            "use_cache": True,
        }

    print()
    gen_input = GenerationInput(
        first_names=tuple(first_names),
        last_names=tuple(last_names),
        keywords=tuple(keywords),
        numbers=tuple(numbers),
        usernames=tuple(usernames),
        domains=tuple(domains),
        depth=depth,
        expand_years=expand_years,
        validate_providers=validate_providers,
        limit=limit,
    )
    return gen_input, output_format, output_path, ghunt_config, leaks_config, us_config, maigret_config, identity_config, free_api_config


def _has_flag(args_list: Sequence[str], *flags: str) -> bool:
    """Sprawdza, czy którakolwiek z podanych flag została jawnie przekazana w CLI."""
    flag_set = set(flags)
    for token in args_list:
        if token in flag_set:
            return True
        if any(token.startswith(f"{flag}=") for flag in flag_set):
            return True
    return False


def _apply_scan_profile_defaults(args: argparse.Namespace, args_list: Sequence[str]) -> None:
    """Stosuje limity z wybranego `--scan-profile`, nie nadpisując jawnych flag."""
    profile = SCAN_PROFILES[args.scan_profile]
    if not _has_flag(args_list, "--depth") and not args.full_run:
        args.depth = profile.default_depth
    if not _has_flag(args_list, "--limit") and not args.full_run:
        args.limit = profile.local_limit
    if not _has_flag(args_list, "--leaks-deep-limit") and not args.full_run:
        args.leaks_deep_limit = profile.xon_deep_limit
    if not _has_flag(args_list, "--identity-email-limit") and not args.full_run:
        args.identity_email_limit = profile.identity_email_limit
    if not _has_flag(args_list, "--user-scanner-limit") and not args.full_run:
        args.user_scanner_limit = profile.user_scanner_limit
    if not _has_flag(args_list, "--user-scanner-cross-scan") and not args.full_run:
        args.user_scanner_cross_scan = profile.user_scanner_cross_scan
    if not _has_flag(args_list, "--maigret-top-sites") and not args.full_run:
        args.maigret_top_sites = profile.maigret_top_sites


def _apply_full_run_defaults(args: argparse.Namespace, args_list: Sequence[str]) -> None:
    """Ustawia logiczne, maksymalne parametry dla `--full-run` bez nadpisywania jawnych flag."""
    if not _has_flag(args_list, "--depth"):
        args.depth = DepthLevel.DEEP.value
    if not _has_flag(args_list, "-p", "--preset") and not _has_flag(args_list, "-d", "--domains"):
        args.preset = "all"
    if not _has_flag(args_list, "--limit"):
        # Logiczny bezpieczny sufit chroniący przed wielogodzinnym skanem i natychmiastową blokadą IP
        args.limit = 50
    if not _has_flag(args_list, "--format"):
        args.format = OutputFormat.JSON.value

    args.check_ghunt = True
    if not _has_flag(args_list, "--ghunt-scope"):
        args.ghunt_scope = "all"

    args.leaks = True
    if not _has_flag(args_list, "--leaks-deep-limit"):
        args.leaks_deep_limit = 25

    args.user_scanner = True
    if not _has_flag(args_list, "--user-scanner-limit"):
        args.user_scanner_limit = 25
    if not _has_flag(args_list, "--user-scanner-cross-scan"):
        args.user_scanner_cross_scan = True

    args.maigret = True
    if not _has_flag(args_list, "--maigret-top-sites"):
        args.maigret_top_sites = 300

    args.identity = True


def _build_input_from_args(args: argparse.Namespace) -> GenerationInput:
    """Tworzy obiekt GenerationInput na podstawie sparsowanych flag CLI."""
    if args.limit < 0:
        raise ValueError("Limit wyników nie może być ujemny (użyj 0, aby wyłączyć limit).")

    if args.preset is not None or args.domains:
        domains = resolve_domains(preset=args.preset, custom_domains=args.domains)
    else:
        domains = resolve_domains(preset="pl")

    if getattr(args, "popular_only", False):
        filtered = filter_popular_domains(domains, keep_custom=True)
        # Zachowaj jawnie podane domeny z -d, jeśli użytkownik podał je ręcznie
        if args.domains and not filtered:
            filtered = resolve_domains(custom_domains=args.domains)
        if not filtered:
            raise ValueError(
                "Po zastosowaniu --popular-only nie pozostała żadna domena. "
                "Użyj presetu 'pl', 'pl_popular', 'popular', 'all' lub podaj własną domenę (-d)."
            )
        domains = filtered

    raw_usernames: list[str] = []
    for group in getattr(args, "username", []) or []:
        if isinstance(group, (list, tuple)):
            raw_usernames.extend(str(item) for item in group)
        else:
            raw_usernames.append(str(group))

    return GenerationInput(
        first_names=tuple(args.first),
        last_names=tuple(args.last),
        keywords=tuple(args.keywords),
        numbers=tuple(args.numbers),
        usernames=tuple(raw_usernames),
        domains=tuple(domains),
        depth=DepthLevel(args.depth),
        expand_years=not args.no_expand_years,
        validate_providers=not args.no_provider_rules,
        limit=args.limit,
    )


def _v1_report_subject(gen_input: GenerationInput) -> str:
    parts = [*gen_input.first_names[:2], *gen_input.last_names[:2]]
    if not parts:
        parts = list(gen_input.usernames[:2])
    if not parts:
        parts = list(gen_input.keywords[:2])
    return "_".join(parts) or "scan"


def _maybe_auto_save_html(
    *,
    no_html: bool,
    html_dir: str,
    html_content: str,
    mode: str,
    subject: str,
    output_format: OutputFormat,
    output_path: str | None,
    quiet: bool,
) -> Path | None:
    """Domyślnie zapisuje samowystarczalny raport HTML w `reports/` (wyłączane przez `--no-html`)."""
    if no_html:
        return None
    if output_format == OutputFormat.HTML and output_path:
        return None
    from namesur.html_report import DEFAULT_REPORTS_DIR, save_html_report

    target_dir = html_dir or DEFAULT_REPORTS_DIR
    try:
        saved = save_html_report(html_content, mode=mode, subject=subject, html_dir=target_dir)
    except OSError as exc:
        if not quiet:
            print(
                term.style(f"  ! {tr('Failed to save HTML report', 'Nie udało się zapisać raportu HTML')}: {exc}", term.YELLOW),
                file=sys.stderr,
            )
        return None
    if not quiet:
        print(
            term.style(
                f"  ✓ {tr('HTML report saved to', 'Raport HTML zapisano do')}: {saved}",
                term.BOLD,
                term.GREEN,
            ),
            file=sys.stderr,
        )
    return saved


def _write_output(rendered: str, output_path: str | None) -> None:
    """Zapisuje wygenerowaną treść do pliku lub na stdout."""
    if not output_path:
        sys.stdout.write(rendered)
        return

    path = Path(output_path)
    if path.parent and str(path.parent) != ".":
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(rendered, encoding="utf-8")


def _print_summary(
    gen_input: GenerationInput,
    result_count: int,
    total_raw: int,
    total_valid_unique: int,
    estimated_raw: int,
    truncated: bool,
    output_path: str | None,
) -> None:
    """Wypisuje zwięzłe statystyki na stderr (EN domyślnie, `--pl` PL)."""
    filtered_or_dups = max(0, total_raw - total_valid_unique)
    target_info = f" -> {output_path}" if output_path else ""
    if truncated and total_valid_unique > result_count:
        print(
            tr(
                f"Generated: {result_count} addresses (out of {total_valid_unique} valid unique, raw: {total_raw}, est.: {estimated_raw}){target_info}.",
                f"Wygenerowano: {result_count} adresów (z {total_valid_unique} poprawnych i unikalnych, surowych: {total_raw}, szacunek: {estimated_raw}){target_info}.",
            ),
            file=sys.stderr,
        )
        print(
            tr(
                f"Note: reached limit of {gen_input.limit} results. Use --limit to adjust.",
                f"Uwaga: osiągnięto limit {gen_input.limit} wyników. Użyj --limit aby go zmienić.",
            ),
            file=sys.stderr,
        )
    elif truncated:
        print(
            tr(
                f"Generated: {result_count} addresses (stopped at limit {gen_input.limit}, raw: {total_raw}, est.: {estimated_raw}){target_info}.",
                f"Wygenerowano: {result_count} adresów (przerwano na limicie {gen_input.limit}, surowych: {total_raw}, szacunek: {estimated_raw}){target_info}.",
            ),
            file=sys.stderr,
        )
        print(
            tr(
                "Note: increase --limit or use --limit 0 for more results.",
                "Uwaga: aby uzyskać więcej wyników, zwiększ --limit lub użyj --limit 0.",
            ),
            file=sys.stderr,
        )
    else:
        print(
            tr(
                f"Generated: {result_count} unique addresses (raw: {total_raw}, filtered/duplicates: {filtered_or_dups}){target_info}.",
                f"Wygenerowano: {result_count} unikalnych adresów (surowych: {total_raw}, odfiltrowanych/duplikatów: {filtered_or_dups}){target_info}.",
            ),
            file=sys.stderr,
        )

    if (
        gen_input.keywords
        and (gen_input.first_names or gen_input.last_names)
        and gen_input.depth != DepthLevel.DEEP
    ):
        print(
            tr(
                "Tip: keywords are combined with names in --depth deep mode.",
                "Wskazówka: słowa kluczowe łączone są z imieniem/nazwiskiem w trybie --depth deep.",
            ),
            file=sys.stderr,
        )


def main(argv: Sequence[str] | None = None) -> int:
    """Główny punkt wejścia programu CLI."""
    args_list = list(sys.argv[1:] if argv is None else argv)
    resolve_initial_lang(args_list)
    parser = build_parser()

    try:
        ghunt_config: dict[str, object] | None = None
        leaks_config: dict[str, object] | None = None
        us_config: dict[str, object] | None = None
        maigret_config: dict[str, object] | None = None
        identity_config: dict[str, object] | None = None
        free_api_config: dict[str, object] | None = None
        no_html = False
        html_dir = "reports"

        if not args_list:
            if sys.stdin.isatty() and sys.stdout.isatty():
                from namesur.tui import run_tui

                try:
                    tui_argv = run_tui()
                except Exception as exc:
                    print(f"Nie udało się uruchomić TUI ({exc}). Przechodzę do kreatora tekstowego.", file=sys.stderr)
                else:
                    if tui_argv is None:
                        print("Anulowano.", file=sys.stderr)
                        return 0
                    print(f"\nUruchamiam: namesur {' '.join(tui_argv)}\n", file=sys.stderr)
                    return main(tui_argv)

            (
                gen_input,
                output_format,
                output_path,
                ghunt_config,
                leaks_config,
                us_config,
                maigret_config,
                identity_config,
                free_api_config,
            ) = _run_interactive_wizard()
            quiet = False
        else:
            args = parser.parse_args(args_list)
            if args.doctor:
                from namesur.doctor import collect_doctor_report, format_doctor_report

                checks, exit_code = collect_doctor_report()
                print(format_doctor_report(checks))
                return exit_code

            if args.web_gui:
                from namesur.web_gui import start_web_gui

                if args.web_port < 0 or args.web_port > 65535:
                    raise ValueError("Parametr --web-port musi być w zakresie 0..65535.")
                return start_web_gui(
                    port=args.web_port,
                    open_browser=not args.no_open_browser,
                )

            if args.configure_keys:
                from namesur.free_apis.keys import run_configure_keys_wizard

                return run_configure_keys_wizard(target_file=args.keys_file)

            if args.keys_status:
                from namesur.free_apis.keys import format_keys_status, load_api_keys

                store = load_api_keys(keys_file=args.keys_file)
                print(format_keys_status(store))
                return 0

            if args.verify_keys:
                from namesur.free_apis.keys import load_api_keys, verify_configured_keys

                store = load_api_keys(keys_file=args.keys_file)
                if not store.configured_services():
                    print("Brak skonfigurowanych kluczy API. Użyj: namesur --configure-keys", file=sys.stderr)
                    return 2
                proxy_for_verify = get_effective_proxy(args.proxy)
                if args.proxy:
                    proxy_for_verify = validate_proxy_url(args.proxy)
                rows = verify_configured_keys(store, proxy_url=proxy_for_verify)
                for row in rows:
                    print(f"{row['id']:<17} {row['status']:<36} {row['detail']}")
                return 0

            if args.ui:
                from namesur.tui import run_tui

                try:
                    tui_argv = run_tui()
                except RuntimeError as exc:
                    print(f"Błąd: {exc}", file=sys.stderr)
                    return 2
                if tui_argv is None:
                    print("Anulowano.", file=sys.stderr)
                    return 0
                print(f"\nUruchamiam: namesur {' '.join(tui_argv)}\n", file=sys.stderr)
                return main(tui_argv)

            if args.interactive:
                (
                    gen_input,
                    output_format,
                    output_path,
                    ghunt_config,
                    leaks_config,
                    us_config,
                    maigret_config,
                    identity_config,
                    free_api_config,
                ) = _run_interactive_wizard()
                quiet = args.quiet
            elif args.email:
                if args.first or args.last:
                    raise ValueError(
                        "Tryb v2 (--email) działa osobno i nie łączy się z parametrami generatora (-f / -l)."
                    )
                if args.max_pivots < 0:
                    raise ValueError("Parametr --max-pivots nie może być ujemny.")

                from namesur.single_email import (
                    SingleEmailOptions,
                    build_single_email_plan,
                    format_single_email_result,
                    format_single_email_summary,
                    run_single_email_pipeline,
                )

                proxy_v2 = validate_proxy_url(args.proxy) if args.proxy else get_effective_proxy(None)
                v2_opts = SingleEmailOptions(
                    email=args.email,
                    enable_leaks=not args.no_leaks,
                    enable_identity=not args.no_identity,
                    enable_user_scanner=not args.no_user_scanner,
                    enable_ghunt=not args.no_ghunt,
                    enable_maigret=not args.no_maigret,
                    enable_free_apis=bool(args.need_api_free),
                    derive_username=bool(args.derive_username),
                    max_pivots=int(args.max_pivots),
                    use_hash_leakcheck=not args.leaks_no_hash,
                    use_cache=not args.no_cache,
                    skip_one_time_credits=bool(args.skip_one_time_credits),
                    scan_profile=args.scan_profile,
                    timeout=float(args.leaks_timeout),
                    proxy_url=proxy_v2,
                    keys_file=args.keys_file,
                    user_scanner_cross_scan=True,
                    user_scanner_delay=float(args.user_scanner_delay),
                    user_scanner_concurrency=int(args.user_scanner_concurrency),
                    user_scanner_timeout=int(args.user_scanner_timeout),
                    maigret_top_sites=int(args.maigret_top_sites),
                    maigret_timeout=int(args.maigret_timeout),
                    ghunt_delay=float(args.ghunt_delay),
                    ghunt_timeout=int(args.ghunt_timeout),
                    ghunt_force=bool(args.check_ghunt),
                    free_api_providers=args.need_api_free_providers,
                    context_keywords=tuple(args.keywords),
                )

                if args.dry_run:
                    import json as _json

                    plan_v2 = build_single_email_plan(v2_opts)
                    print(_json.dumps(plan_v2, ensure_ascii=False, indent=2))
                    return 0

                if not args.quiet:
                    notice_lines = [ln.strip() for ln in get_rate_limit_notice().splitlines() if ln.strip()]
                    print(
                        term.box(
                            notice_lines[0],
                            notice_lines[1:],
                            border_code=term.YELLOW,
                            title_code=term.BOLD + term.YELLOW,
                        )
                        + "\n",
                        file=sys.stderr,
                    )

                def _cli_emit(stage: str, pct: int, level: str, msg: str) -> None:
                    if not args.quiet:
                        print(term.progress_line(pct, stage, msg), file=sys.stderr)

                v2_report = run_single_email_pipeline(v2_opts, on_event=_cli_emit)

                if args.dehashed:
                    from namesur.dehashed_adapter import format_dehashed_summary, run_dehashed_emails
                    from namesur.single_email.pipeline import _merge_breach

                    dh_rep = run_dehashed_emails(
                        [v2_report.email],
                        keys_file=args.keys_file,
                        use_cache=not args.no_cache,
                        proxy_url=proxy_v2,
                    )
                    v2_report.provider_statuses["dehashed"] = dh_rep.status if dh_rep.status != "ok" else (
                        "hit" if dh_rep.emails_hit > 0 else "not_found"
                    )
                    v2_report.raw_api_data["dehashed"] = dh_rep.to_dict()
                    v2_report.warnings.extend(w for w in dh_rep.warnings if w not in v2_report.warnings)
                    dh_em = dh_rep.by_email.get(v2_report.email)
                    if dh_em and dh_em.databases:
                        bmap = {b["key"]: b for b in v2_report.breach_timeline}
                        for db_name in dh_em.databases:
                            _merge_breach(bmap, name=db_name, sources=["dehashed"])
                        v2_report.breach_timeline = sorted(
                            bmap.values(),
                            key=lambda item: (item["date"] or "9999", item["name"].lower()),
                        )
                    if not args.quiet:
                        print(format_dehashed_summary(dh_rep), file=sys.stderr)
                    if dh_rep.status == "missing_key" and all(
                        (args.no_leaks, args.no_identity, args.no_user_scanner, args.no_ghunt, args.no_maigret, not args.need_api_free)
                    ):
                        return 2

                out_fmt = OutputFormat(args.format) if _has_flag(args_list, "--format") else OutputFormat.JSON
                rendered_v2 = format_single_email_result(v2_report, out_fmt)
                _write_output(rendered_v2, args.output)
                if not args.quiet:
                    print("\n" + format_single_email_summary(v2_report), file=sys.stderr)
                    if args.output:
                        print(
                            term.style(
                                f"  ✓ {tr('Report v2 saved to', 'Raport v2 zapisano do')}: {args.output}",
                                term.BOLD,
                                term.GREEN,
                            ),
                            file=sys.stderr,
                        )
                from namesur.html_report import render_single_email_html

                html_v2 = rendered_v2 if out_fmt == OutputFormat.HTML else render_single_email_html(v2_report)
                _maybe_auto_save_html(
                    no_html=bool(getattr(args, "no_html", False)),
                    html_dir=str(getattr(args, "html_dir", "reports") or "reports"),
                    html_content=html_v2,
                    mode="v2",
                    subject=v2_report.email,
                    output_format=out_fmt,
                    output_path=args.output,
                    quiet=args.quiet,
                )
                return 130 if v2_report.aborted else 0
            else:
                if args.full_run:
                    _apply_full_run_defaults(args, args_list)
                else:
                    _apply_scan_profile_defaults(args, args_list)
                profile_spec = SCAN_PROFILES[args.scan_profile]
                gen_input = _build_input_from_args(args)
                output_format = OutputFormat(args.format)
                output_path = args.output
                quiet = args.quiet
                no_html = bool(getattr(args, "no_html", False))
                html_dir = str(getattr(args, "html_dir", "reports") or "reports")

                effective_proxy = get_effective_proxy(args.proxy)
                if args.proxy:
                    effective_proxy = validate_proxy_url(args.proxy)

                if args.preset and "all_extended" in args.preset.lower() and not quiet:
                    print(
                        "Uwaga: preset 'all_extended' zawiera domeny regionalne Microsoft (duża liczba kombinacji).",
                        file=sys.stderr,
                    )

                if args.full_run and not quiet:
                    print(
                        "Tryb --full-run: włączono GHUNT-Masscan, --leaks, --identity, --user-scanner (cross-scan) "
                        "oraz --maigret (jeśli podano -u) "
                        f"[depth={args.depth}, preset={args.preset or 'custom'}, limit={args.limit}, format={args.format}].",
                        file=sys.stderr,
                    )
                if args.check_ghunt:
                    ghunt_config = {
                        "scope": args.ghunt_scope,
                        "delay": args.ghunt_delay,
                        "timeout": args.ghunt_timeout,
                        "only_existing": args.ghunt_only_existing,
                    }
                if args.leaks:
                    if args.leaks_deep_limit < 0:
                        raise ValueError("Parametr --leaks-deep-limit nie może być ujemny.")
                    if args.leaks_timeout <= 0:
                        raise ValueError("Parametr --leaks-timeout musi być większy od zera.")
                    leaks_config = {
                        "providers": args.leaks_providers,
                        "use_hash": not args.leaks_no_hash,
                        "deep_limit": args.leaks_deep_limit,
                        "timeout": args.leaks_timeout,
                        "use_cache": not args.no_cache,
                    }
                if args.user_scanner:
                    if args.user_scanner_limit < 0:
                        raise ValueError("Parametr --user-scanner-limit nie może być ujemny.")
                    if args.user_scanner_delay < 0:
                        raise ValueError("Parametr --user-scanner-delay nie może być ujemny.")
                    if args.user_scanner_concurrency < 1 or args.user_scanner_concurrency > 500:
                        raise ValueError("Parametr --user-scanner-concurrency musi być w zakresie 1..500.")
                    if args.user_scanner_timeout < 1:
                        raise ValueError("Parametr --user-scanner-timeout musi być >= 1.")
                    cats = tuple(c.strip() for c in args.user_scanner_categories.split(",") if c.strip())
                    mods = tuple(m.strip() for m in args.user_scanner_modules.split(",") if m.strip())
                    us_config = {
                        "binary_path": args.user_scanner_path,
                        "limit": args.user_scanner_limit,
                        "categories": cats,
                        "modules": mods,
                        "delay": args.user_scanner_delay,
                        "concurrency": args.user_scanner_concurrency,
                        "request_timeout": args.user_scanner_timeout,
                        "cross_scan": args.user_scanner_cross_scan,
                        "use_cache": not args.no_cache,
                    }
                if args.maigret:
                    if args.maigret_top_sites < 1:
                        raise ValueError("Parametr --maigret-top-sites musi być >= 1.")
                    if args.maigret_timeout < 1:
                        raise ValueError("Parametr --maigret-timeout musi być >= 1.")
                    maigret_config = {
                        "binary_path": args.maigret_path,
                        "top_sites": args.maigret_top_sites,
                        "request_timeout": args.maigret_timeout,
                        "save_raw": args.maigret_save_raw,
                        "use_cache": not args.no_cache,
                    }
                if args.identity:
                    if args.identity_email_limit < 0:
                        raise ValueError("Parametr --identity-email-limit nie może być ujemny.")
                    if args.identity_timeout <= 0:
                        raise ValueError("Parametr --identity-timeout musi być większy od zera.")
                    identity_config = {
                        "providers": args.identity_providers,
                        "email_limit": args.identity_email_limit,
                        "timeout": args.identity_timeout,
                        "github_events": args.identity_github_events,
                        "use_cache": not args.no_cache,
                    }
                if args.need_api_free:
                    free_api_config = {
                        "providers": args.need_api_free_providers,
                        "keys_file": args.keys_file,
                        "non_interactive": args.non_interactive,
                        "skip_one_time_credits": args.skip_one_time_credits,
                        "use_cache": not args.no_cache,
                    }
                elif args.full_run:
                    from namesur.free_apis.keys import load_api_keys

                    if load_api_keys(keys_file=args.keys_file).configured_services():
                        free_api_config = {
                            "providers": args.need_api_free_providers,
                            "keys_file": args.keys_file,
                            "non_interactive": True,
                            "skip_one_time_credits": args.skip_one_time_credits,
                            "use_cache": not args.no_cache,
                        }

        estimated = estimate_candidates(gen_input)
        if not quiet and estimated > _LARGE_ESTIMATE_THRESHOLD:
            print(
                f"Uwaga: duża przestrzeń kombinacji (szac. {estimated} surowych kandydatów).",
                file=sys.stderr,
            )

        result = generate_emails(gen_input)
        is_dry_run = bool(args_list and not args.interactive and getattr(args, "dry_run", False))
        active_profile = SCAN_PROFILES[getattr(args, "scan_profile", "medium")] if (args_list and not args.interactive) else SCAN_PROFILES["medium"]
        active_proxy = (
            effective_proxy
            if (args_list and not args.interactive)
            else get_effective_proxy(None)
        )

        # --dry-run: pokaż wyłącznie plan i estymację budżetu (0 zapytań sieciowych)
        if is_dry_run:
            plan = estimate_scan_plan(
                profile=active_profile,
                unique_email_count=len(result.emails),
                domains=list(gen_input.domains),
                enable_ghunt=ghunt_config is not None,
                enable_leaks=leaks_config is not None,
                enable_identity=identity_config is not None,
                enable_user_scanner=us_config is not None,
                enable_maigret=maigret_config is not None,
                usernames_count=len(gen_input.usernames),
                leaks_deep_limit=int(leaks_config["deep_limit"]) if leaks_config else 0,
                identity_email_limit=int(identity_config["email_limit"]) if identity_config else 0,
                user_scanner_limit=int(us_config["limit"]) if us_config else 0,
                maigret_top_sites=int(maigret_config["top_sites"]) if maigret_config else 0,
            )
            print(format_scan_plan(plan))
            return 0

        # Tryb offline (bez flag sieciowych)
        dehashed_enabled = bool(args_list and not args.interactive and getattr(args, "dehashed", False))
        if (
            ghunt_config is None
            and leaks_config is None
            and us_config is None
            and maigret_config is None
            and identity_config is None
            and free_api_config is None
            and not dehashed_enabled
        ):
            rendered = format_result(result, output_format, depth=gen_input.depth)
            _write_output(rendered, output_path)
            if not quiet:
                _print_summary(
                    gen_input=gen_input,
                    result_count=len(result.emails),
                    total_raw=result.total_raw,
                    total_valid_unique=result.total_valid_unique,
                    estimated_raw=result.estimated_raw,
                    truncated=result.truncated,
                    output_path=output_path,
                )
            from namesur.html_report import render_generation_html

            html_offline = rendered if output_format == OutputFormat.HTML else render_generation_html(result, depth=gen_input.depth)
            _maybe_auto_save_html(
                no_html=no_html,
                html_dir=html_dir,
                html_content=html_offline,
                mode="v1",
                subject=_v1_report_subject(gen_input),
                output_format=output_format,
                output_path=output_path,
                quiet=quiet,
            )
            return 0

        if not quiet:
            notice_lines = [ln.strip() for ln in get_rate_limit_notice().splitlines() if ln.strip()]
            print(
                term.box(
                    notice_lines[0],
                    notice_lines[1:],
                    border_code=term.YELLOW,
                    title_code=term.BOLD + term.YELLOW,
                )
                + "\n",
                file=sys.stderr,
            )
            _print_summary(
                gen_input=gen_input,
                result_count=len(result.emails),
                total_raw=result.total_raw,
                total_valid_unique=result.total_valid_unique,
                estimated_raw=result.estimated_raw,
                truncated=result.truncated,
                output_path=None,
            )

        # Etap GHUNT-Masscan (opcjonalny, leniwie ładowany)
        ghunt_scan_result = None
        if ghunt_config is not None:
            from namesur.ghunt_adapter import (
                GHuntIntegrationError,
                GHuntNotInstalledError,
                GHuntOptions,
                filter_emails_for_ghunt,
                format_ghunt_result,
                format_ghunt_summary,
                run_ghunt_scan,
            )

            ghunt_options = GHuntOptions(
                scope=str(ghunt_config["scope"]),
                delay=float(ghunt_config["delay"]),
                timeout=int(ghunt_config["timeout"]),
                only_existing=bool(ghunt_config["only_existing"]),
            )
            selected_emails, skipped_count = filter_emails_for_ghunt(
                result.emails, scope=ghunt_options.scope
            )
            if not selected_emails:
                msg = (
                    "Brak adresów w domenach Google (gmail.com, googlemail.com) do sprawdzenia. "
                    "Dodaj domenę gmail.com lub użyj --ghunt-scope all."
                )
                print(msg, file=sys.stderr)
                if (
                    leaks_config is None
                    and us_config is None
                    and maigret_config is None
                    and identity_config is None
                    and free_api_config is None
                ):
                    return 0
            else:
                if not quiet and skipped_count > 0:
                    print(
                        f"Informacja: GHunt sprawdza konta Google — wybrano {len(selected_emails)} adres(ów) "
                        f"z domen Google (pominięto {skipped_count} z innych domen). "
                        "Użyj --ghunt-scope all, aby sprawdzić całą pulę.",
                        file=sys.stderr,
                    )
                try:
                    ghunt_scan_result = run_ghunt_scan(
                        result.emails,
                        ghunt_options,
                        stream_output=not quiet,
                    )
                except GHuntNotInstalledError as exc:
                    print(f"Błąd: {exc}", file=sys.stderr)
                    if (
                        leaks_config is None
                        and us_config is None
                        and maigret_config is None
                        and identity_config is None
                        and free_api_config is None
                    ):
                        return 127
                except GHuntIntegrationError as exc:
                    print(f"Błąd: {exc}", file=sys.stderr)
                    if (
                        leaks_config is None
                        and us_config is None
                        and maigret_config is None
                        and identity_config is None
                        and free_api_config is None
                    ):
                        return 1

            # Tryb wyłącznie --check-ghunt
            if (
                leaks_config is None
                and us_config is None
                and maigret_config is None
                and identity_config is None
                and free_api_config is None
            ):
                assert ghunt_scan_result is not None
                rendered_ghunt = format_ghunt_result(ghunt_scan_result, output_format)
                _write_output(rendered_ghunt, output_path)
                if not quiet:
                    print(format_ghunt_summary(ghunt_scan_result), file=sys.stderr)
                    if output_path:
                        print(f"Wyniki weryfikacji zapisano do: {output_path}", file=sys.stderr)
                elif ghunt_scan_result.error_message:
                    print(f"Uwaga: {ghunt_scan_result.error_message}", file=sys.stderr)
                from namesur.html_report import render_ghunt_html

                html_gh = rendered_ghunt if output_format == OutputFormat.HTML else render_ghunt_html(ghunt_scan_result)
                _maybe_auto_save_html(
                    no_html=no_html,
                    html_dir=html_dir,
                    html_content=html_gh,
                    mode="v1_ghunt",
                    subject=_v1_report_subject(gen_input),
                    output_format=output_format,
                    output_path=output_path,
                    quiet=quiet,
                )
                return ghunt_scan_result.exit_code

            if ghunt_scan_result is not None and not quiet:
                print(format_ghunt_summary(ghunt_scan_result), file=sys.stderr)

        from namesur.leaks import (
            LeakOptions,
            LeaksReport,
            format_leaks_result,
            format_leaks_summary,
            parse_providers_arg,
            run_leak_pipeline,
        )

        ghunt_entries = ghunt_scan_result.results if ghunt_scan_result is not None else None
        leaks_report: LeaksReport | None = None

        # Etap --leaks (opcjonalny)
        if leaks_config is not None:
            from namesur.leaks.pipeline import extract_birth_years

            providers = parse_providers_arg(str(leaks_config["providers"]))
            leak_options = LeakOptions(
                providers=providers,
                use_hash_leakcheck=bool(leaks_config["use_hash"]),
                deep_limit=int(leaks_config["deep_limit"]),
                timeout=float(leaks_config["timeout"]),
                use_cache=bool(leaks_config["use_cache"]),
                email_limit=active_profile.leaks_email_limit,
                xon_check_limit=active_profile.xon_check_limit,
                proxy_url=active_proxy,
                birth_years=extract_birth_years(gen_input.numbers),
                user_keywords=gen_input.keywords,
                user_first_names=gen_input.first_names,
                user_usernames=gen_input.usernames,
                custom_domains=gen_input.domains,
                has_numbers_input=bool(gen_input.numbers),
            )
            leaks_report = run_leak_pipeline(
                result.emails,
                leak_options,
                ghunt_results=ghunt_entries,
            )

        # Etap --user-scanner (email-only, uruchamiany na czołówce po GHunt / --leaks)
        if us_config is not None:
            from namesur.user_scanner_adapter import (
                UserScannerOptions,
                apply_user_scanner_to_assessments,
                build_baseline_assessments,
                format_user_scanner_summary,
                merge_user_scanner_metadata,
                run_user_scanner_scan,
            )

            if leaks_report is None:
                baseline = build_baseline_assessments(result.emails, ghunt_results=ghunt_entries)
                leaks_report = LeaksReport(
                    assessments=baseline,
                    metadata={
                        "disclaimer": (
                            "Ranking stanowi heurystyczne typowanie prawdopodobieństwa oparte na "
                            "publicznych metadatach i wynikach user-scanner, a nie dowód własności adresu."
                        ),
                        "candidates_input": len(result.emails),
                        "candidates_unique": len(baseline),
                        "duplicates_removed_before_network": max(0, len(result.emails) - len(baseline)),
                        "enabled_providers": [],
                        "leakcheck_hashed": False,
                        "catalogs": {},
                    },
                )

            user_tokens = tuple(gen_input.keywords) + tuple(gen_input.first_names) + tuple(gen_input.last_names)
            us_options = UserScannerOptions(
                binary_path=us_config["binary_path"],  # type: ignore[arg-type]
                limit=int(us_config["limit"]),
                categories=tuple(us_config["categories"]),  # type: ignore[arg-type]
                modules=tuple(us_config["modules"]),  # type: ignore[arg-type]
                delay=float(us_config["delay"]),
                concurrency=int(us_config["concurrency"]),
                request_timeout=int(us_config["request_timeout"]),
                cross_scan=bool(us_config["cross_scan"]),
                use_cache=bool(us_config["use_cache"]),
                user_tokens=user_tokens,
                proxy_url=active_proxy,
            )

            ordered_emails = [a.email for a in leaks_report.assessments]
            us_report = run_user_scanner_scan(ordered_emails, us_options)
            apply_user_scanner_to_assessments(
                leaks_report.assessments,
                us_report,
                user_tokens=user_tokens,
                has_user_keyword=bool(gen_input.keywords),
            )
            merge_user_scanner_metadata(leaks_report, us_report)

            if not quiet:
                print(format_user_scanner_summary(us_report), file=sys.stderr)

        # Etap --maigret (dodatkowe pomocnicze poszlaki dla podanych username'ów)
        if maigret_config is not None:
            from namesur.leaks.pipeline import extract_birth_years
            from namesur.maigret_adapter import (
                MaigretOptions,
                apply_maigret_to_assessments,
                format_maigret_summary,
                merge_maigret_into_report,
                run_maigret_scan,
            )

            if leaks_report is None:
                from namesur.user_scanner_adapter import build_baseline_assessments

                baseline = build_baseline_assessments(result.emails, ghunt_results=ghunt_entries)
                leaks_report = LeaksReport(
                    assessments=baseline,
                    metadata={
                        "disclaimer": (
                            "Ranking stanowi heurystyczne typowanie prawdopodobieństwa oparte na "
                            "publicznych metadatach i poszlakach, a nie dowód własności adresu."
                        ),
                        "candidates_input": len(result.emails),
                        "candidates_unique": len(baseline),
                        "duplicates_removed_before_network": max(0, len(result.emails) - len(baseline)),
                        "enabled_providers": [],
                        "leakcheck_hashed": False,
                        "catalogs": {},
                    },
                )

            raw_out_dir = Path(output_path).parent if output_path else None
            maigret_options = MaigretOptions(
                binary_path=maigret_config["binary_path"],  # type: ignore[arg-type]
                top_sites=int(maigret_config["top_sites"]),
                request_timeout=int(maigret_config["request_timeout"]),
                save_raw=bool(maigret_config["save_raw"]),
                raw_output_dir=raw_out_dir,
                use_cache=bool(maigret_config["use_cache"]),
                proxy_url=active_proxy,
                first_names=gen_input.first_names,
                last_names=gen_input.last_names,
                keywords=gen_input.keywords,
                birth_years=extract_birth_years(gen_input.numbers),
            )
            maigret_report = run_maigret_scan(gen_input.usernames, maigret_options)
            apply_maigret_to_assessments(leaks_report.assessments, maigret_report)
            merge_maigret_into_report(leaks_report, maigret_report)
            leaks_report.maigret = maigret_report.to_dict()

            if not quiet:
                print(format_maigret_summary(maigret_report), file=sys.stderr)
            elif maigret_report.status == "skipped_no_username":
                print(maigret_report.warnings[0], file=sys.stderr)

        # Etap --identity (6 bezkluczowych publicznych API korelacji tożsamości)
        if identity_config is not None:
            from namesur.identity.pipeline import (
                IdentityOptions,
                apply_identity_to_assessments,
                format_identity_summary,
                merge_identity_into_report,
                parse_identity_providers_arg,
                run_identity_pipeline,
            )
            from namesur.leaks.pipeline import extract_birth_years

            if leaks_report is None:
                from namesur.user_scanner_adapter import build_baseline_assessments

                baseline = build_baseline_assessments(result.emails, ghunt_results=ghunt_entries)
                leaks_report = LeaksReport(
                    assessments=baseline,
                    metadata={
                        "disclaimer": (
                            "Ranking stanowi heurystyczne typowanie prawdopodobieństwa oparte na "
                            "publicznych metadatach tożsamości, a nie dowód własności adresu."
                        ),
                        "candidates_input": len(result.emails),
                        "candidates_unique": len(baseline),
                        "duplicates_removed_before_network": max(0, len(result.emails) - len(baseline)),
                        "enabled_providers": [],
                        "leakcheck_hashed": False,
                        "catalogs": {},
                    },
                )

            id_providers = parse_identity_providers_arg(str(identity_config["providers"]))
            id_options = IdentityOptions(
                providers=id_providers,
                email_limit=int(identity_config["email_limit"]),
                gitlab_email_limit=active_profile.gitlab_email_limit,
                timeout=float(identity_config["timeout"]),
                github_events=bool(identity_config["github_events"]),
                use_cache=bool(identity_config["use_cache"]),
                proxy_url=active_proxy,
                first_names=gen_input.first_names,
                last_names=gen_input.last_names,
                usernames=gen_input.usernames,
                keywords=gen_input.keywords,
                birth_years=extract_birth_years(gen_input.numbers),
                custom_domains=gen_input.domains,
            )
            id_report = run_identity_pipeline(leaks_report.assessments, id_options)
            apply_identity_to_assessments(leaks_report.assessments, id_report, id_options)
            merge_identity_into_report(leaks_report, id_report)

            if not quiet:
                print(format_identity_summary(id_report, leaks_report.assessments), file=sys.stderr)

        # Etap --need-api-free (33 opcjonalne usługi z darmowym kluczem API)
        if free_api_config is not None:
            from namesur.free_apis.keys import load_api_keys, run_configure_keys_wizard
            from namesur.free_apis.pipeline import (
                FreeApiOptions,
                apply_free_apis_to_assessments,
                format_free_api_summary,
                merge_free_apis_into_report,
                parse_free_api_providers_arg,
                run_free_api_pipeline,
            )
            from namesur.leaks.pipeline import extract_birth_years

            selected_free_providers = parse_free_api_providers_arg(str(free_api_config["providers"]))
            key_store = load_api_keys(keys_file=free_api_config["keys_file"])  # type: ignore[arg-type]
            non_interactive = bool(free_api_config["non_interactive"])
            only_free_api = (
                ghunt_config is None
                and leaks_config is None
                and us_config is None
                and maigret_config is None
                and identity_config is None
            )

            active_specs = [
                s for s in key_store.configured_services() if s.id in selected_free_providers
            ]
            missing_specs = [
                s for s in key_store.missing_services() if s.id in selected_free_providers
            ]

            run_free_stage = True
            if not active_specs:
                msg = (
                    "Flaga --need-api-free wymaga co najmniej jednego darmowego klucza API.\n"
                    "Największy zysk na start: GITHUB_TOKEN, GRAVATAR_API_KEY, STACKEXCHANGE_API_KEY, "
                    "HUNTER_API_KEY, TAVILY_API_KEY.\n"
                    "Aby dodać klucze: namesur --configure-keys  (status: namesur --keys-status)."
                )
                print(msg, file=sys.stderr)
                if not non_interactive and sys.stdin.isatty():
                    if _prompt_yes_no("Czy chcesz uruchomić kreator dodawania kluczy teraz? [t/N]: ", default=False):
                        run_configure_keys_wizard(target_file=free_api_config["keys_file"])  # type: ignore[arg-type]
                        key_store = load_api_keys(keys_file=free_api_config["keys_file"])  # type: ignore[arg-type]
                        active_specs = [
                            s for s in key_store.configured_services() if s.id in selected_free_providers
                        ]
                if not active_specs:
                    if only_free_api:
                        return 2
                    run_free_stage = False
            elif missing_specs and not quiet:
                act_names = ", ".join(s.id for s in active_specs)
                print(
                    f"[--need-api-free] Aktywne klucze ({len(active_specs)}): {act_names} | "
                    f"Brakujące: {len(missing_specs)} (zostaną pominięte jako missing_key).",
                    file=sys.stderr,
                )
                if not non_interactive and sys.stdin.isatty():
                    choice = _prompt_choice(
                        "[1] Uruchom tylko z aktywnymi (domyślne), [2] Dodaj brakujące w kreatorze, [3] Anuluj: ",
                        valid=("1", "2", "3"),
                        default="1",
                    )
                    if choice == "2":
                        run_configure_keys_wizard(target_file=free_api_config["keys_file"])  # type: ignore[arg-type]
                        key_store = load_api_keys(keys_file=free_api_config["keys_file"])  # type: ignore[arg-type]
                    elif choice == "3":
                        if only_free_api:
                            return 0
                        run_free_stage = False

            if leaks_report is None:
                from namesur.user_scanner_adapter import build_baseline_assessments

                baseline = build_baseline_assessments(result.emails, ghunt_results=ghunt_entries)
                leaks_report = LeaksReport(
                    assessments=baseline,
                    metadata={
                        "disclaimer": (
                            "Ranking stanowi heurystyczne typowanie prawdopodobieństwa oparte na "
                            "publicznych metadatach i darmowych API z kluczem, a nie dowód własności adresu."
                        ),
                        "candidates_input": len(result.emails),
                        "candidates_unique": len(baseline),
                        "duplicates_removed_before_network": max(0, len(result.emails) - len(baseline)),
                        "enabled_providers": [],
                        "leakcheck_hashed": False,
                        "catalogs": {},
                    },
                )

            if run_free_stage:
                free_options = FreeApiOptions(
                    providers=selected_free_providers,
                    scan_profile=active_profile.name,
                    timeout=12.0,
                    use_cache=bool(free_api_config["use_cache"]),
                    skip_one_time_credits=bool(free_api_config["skip_one_time_credits"]),
                    proxy_url=active_proxy,
                    first_names=gen_input.first_names,
                    last_names=gen_input.last_names,
                    usernames=gen_input.usernames,
                    keywords=gen_input.keywords,
                    birth_years=extract_birth_years(gen_input.numbers),
                    custom_domains=gen_input.domains,
                )
                free_report = run_free_api_pipeline(leaks_report.assessments, key_store, free_options)
                apply_free_apis_to_assessments(
                    leaks_report.assessments,
                    free_report,
                    birth_years=extract_birth_years(gen_input.numbers),
                )
                merge_free_apis_into_report(leaks_report, free_report)
                if not quiet:
                    print(format_free_api_summary(free_report, leaks_report.assessments), file=sys.stderr)

        # Etap --dehashed (płatny opt-in, wyłącznie zapytania po adresie e-mail!)
        if dehashed_enabled:
            from namesur.dehashed_adapter import format_dehashed_summary, run_dehashed_emails

            if leaks_report is None:
                from namesur.user_scanner_adapter import build_baseline_assessments

                baseline = build_baseline_assessments(result.emails, ghunt_results=ghunt_entries)
                leaks_report = LeaksReport(
                    assessments=baseline,
                    metadata={
                        "disclaimer": (
                            "Raport obejmuje metadane DeHashed API v2 (bez haseł i hashy haseł)."
                        ),
                        "candidates_input": len(result.emails),
                        "candidates_unique": len(baseline),
                        "duplicates_removed_before_network": max(0, len(result.emails) - len(baseline)),
                        "enabled_providers": [],
                        "leakcheck_hashed": False,
                        "catalogs": {},
                    },
                )
            dh_report = run_dehashed_emails(
                [a.email for a in leaks_report.assessments],
                keys_file=getattr(args, "keys_file", None),
                use_cache=not getattr(args, "no_cache", False),
                proxy_url=active_proxy,
            )
            leaks_report.metadata["dehashed"] = dh_report.to_dict()
            for w in dh_report.warnings:
                if w not in leaks_report.warnings:
                    leaks_report.warnings.append(w)
            for item in leaks_report.assessments:
                dh_em = dh_report.by_email.get(item.email.lower())
                if dh_em and dh_em.status == "hit":
                    item.provider_statuses["dehashed"] = "hit"
                    item.reasons.append(
                        f"DeHashed v2: {len(dh_em.entries)} rekordów ({', '.join(dh_em.databases[:5])})."
                    )
            if not quiet:
                print(format_dehashed_summary(dh_report), file=sys.stderr)
            if (
                dh_report.status == "missing_key"
                and ghunt_config is None
                and leaks_config is None
                and us_config is None
                and maigret_config is None
                and identity_config is None
                and free_api_config is None
            ):
                return 2

        assert leaks_report is not None
        rendered_leaks = format_leaks_result(leaks_report, output_format)
        _write_output(rendered_leaks, output_path)

        if not quiet:
            print("\n" + format_leaks_summary(leaks_report), file=sys.stderr)
            if output_path:
                print(
                    term.style(
                        f"  ✓ {tr('Report saved to', 'Raport zapisano do')}: {output_path}",
                        term.BOLD,
                        term.GREEN,
                    ),
                    file=sys.stderr,
                )
        from namesur.html_report import render_leaks_html

        subject = _v1_report_subject(gen_input)
        html_leaks = rendered_leaks if output_format == OutputFormat.HTML else render_leaks_html(leaks_report, title=subject.replace("_", " "))
        _maybe_auto_save_html(
            no_html=no_html,
            html_dir=html_dir,
            html_content=html_leaks,
            mode="v1",
            subject=subject,
            output_format=output_format,
            output_path=output_path,
            quiet=quiet,
        )

        if leaks_report.aborted:
            return 130
        return 0

    except (KeyboardInterrupt, EOFError):
        print("\nPrzerwano przez użytkownika.", file=sys.stderr)
        return 130
    except (ProxyConfigurationError, ValueError) as exc:
        print(f"Błąd: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Błąd zapisu pliku: {exc}", file=sys.stderr)
        return 1
