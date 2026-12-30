"""Interaktywny interfejs terminalowy (TUI) dla `namesur` oparty na `curses`.

Uruchamiany flagą `namesur --ui` (alias `--tui`) lub bez argumentów w TTY.
Nie wymaga żadnych zewnętrznych bibliotek (korzysta wyłącznie z biblioteki
standardowej Pythona 3.10+). Po zatwierdzeniu konfiguracji buduje standardową
listę argumentów CLI i przekazuje ją do istniejącego `cli.main(argv)` — zero
duplikacji logiki.
"""

from __future__ import annotations

import curses
import shlex
import sys
import textwrap
from dataclasses import dataclass, field
from typing import Any

from namesur.models import RATE_LIMIT_NOTICE_SHORT
from namesur.normalize import split_raw_values


@dataclass
class TuiState:
    """Stan formularza konfiguracyjnego TUI."""

    # Dane o osobie
    first_names: str = ""
    last_names: str = ""
    usernames: str = ""
    keywords: str = ""
    numbers: str = ""

    # Domeny i generowanie
    preset: str = "pl"  # pl | pl_popular | popular | global | privacy | proton | tuta | microsoft | microsoft_regional | all | all_extended | custom
    popular_only: bool = False
    custom_domains: str = ""
    depth: str = "standard"  # basic | standard | deep
    scan_profile: str = "medium"  # low | medium | high | max
    proxy_url: str = ""
    expand_years: bool = True
    provider_rules: bool = True
    limit: str = "500"

    # Integracje sprawdzające
    check_ghunt: bool = False
    ghunt_scope: str = "all"  # all | google
    ghunt_delay: str = "2.0"

    check_leaks: bool = False
    leaks_hash: bool = True
    leaks_deep_limit: str = "20"

    check_user_scanner: bool = False
    us_limit: str = "15"
    us_categories: str = ""
    us_cross_scan: bool = False

    check_maigret: bool = False
    maigret_top_sites: str = "150"
    maigret_save_raw: bool = False

    check_identity: bool = False
    identity_email_limit: str = "25"
    identity_github_events: bool = False

    check_need_api_free: bool = False
    skip_one_time_credits: bool = False

    # Wyjście
    output_format: str = "json"  # json | csv | txt
    output_path: str = ""
    use_cache: bool = True

    def has_any_identity_input(self) -> bool:
        """Sprawdza, czy użytkownik wpisał przynajmniej jedną daną wejściową."""
        return any(
            field_val.strip()
            for field_val in (self.first_names, self.last_names, self.usernames, self.keywords)
        )


@dataclass(frozen=True)
class TuiItem:
    """Pojedyncza pozycja menu TUI."""

    kind: str  # "section" | "text" | "toggle" | "choice" | "action"
    key: str
    label: str
    description: str
    choices: tuple[str, ...] = ()
    indent: int = 0
    parent_flag: str | None = None


def _split_tokens(raw: str) -> list[str]:
    tokens: list[str] = []
    for chunk in split_raw_values([raw]):
        tokens.extend(part for part in chunk.split() if part)
    return tokens


def build_menu_items() -> list[TuiItem]:
    """Zwraca uporządkowaną listę sekcji i kontrolek TUI z polskimi opisami."""
    return [
        TuiItem("section", "", "DANE O OSOBIE", ""),
        TuiItem(
            "text",
            "first_names",
            "Imiona / zdrobnienia",
            "np. Jan, Janek lub Łukasz. Obsługuje polskie znaki i dwuczłonowe imiona.",
        ),
        TuiItem(
            "text",
            "last_names",
            "Nazwiska",
            "np. Kowalski lub Nowak-Kowalski (uwzględnia formę łączoną i osobne człony).",
        ),
        TuiItem(
            "text",
            "usernames",
            "Nazwy użytkownika (-u)",
            "np. Wojtek123, w.kowalski99. Tworzy bezpośrednie adresy <username>@<domena> (bez wybuchu kombinacji).",
        ),
        TuiItem(
            "text",
            "keywords",
            "Słowa kluczowe (-k)",
            "np. warszawa, firma, hobby. Łączone z imieniem/nazwiskiem w trybie deep oraz jako kontekst poszlak.",
        ),
        TuiItem(
            "text",
            "numbers",
            "Liczby / roczniki (-n)",
            "np. 05 94 2005. Dołączane jako sufiksy/prefiksy oraz używane do wykrywania anomalii czasowych.",
        ),

        TuiItem("section", "", "DOMENY I GENEROWANIE", ""),
        TuiItem(
            "choice",
            "preset",
            "Zestaw domen",
            "pl (28), pl_popular (10), popular (16), global (17), privacy (10), proton (4), tuta (6), microsoft (5), microsoft_regional (82), all, all_extended, custom.",
            choices=("pl", "pl_popular", "popular", "global", "privacy", "proton", "tuta", "microsoft", "microsoft_regional", "all", "all_extended", "custom"),
        ),
        TuiItem(
            "toggle",
            "popular_only",
            "Tylko najpopularniejsze (--popular-only)",
            "Pomija rzadkie/historyczne domeny (gazeta.pl, go2.pl, int.pl, vp.pl, amorki.pl, buziaczek.pl itd.) — oszczędza limity API.",
        ),
        TuiItem(
            "choice",
            "scan_profile",
            "Profil skanu (--scan-profile)",
            "low = szybki i bezpieczny, medium = domyślny, high = szeroki, max = pełny zakres z rate limiterem.",
            choices=("low", "medium", "high", "max"),
        ),
        TuiItem(
            "text",
            "proxy_url",
            "Pojedyncze proxy (--proxy)",
            "Opcjonalne http://, https://, socks5:// lub socks5h:// (bez rotacji IP). Puste = bezpośrednie / zmienne env.",
        ),
        TuiItem(
            "text",
            "custom_domains",
            "Własne domeny (-d)",
            "Opcjonalne domeny, np. icloud.com wp.pl firma.pl (przy preset=custom używane są tylko one).",
        ),
        TuiItem(
            "choice",
            "depth",
            "Poziom głębokości",
            "basic = 8 najpopularniejszych wzorców, standard = separatory + roczniki, deep = prefiksy/słowa/inicjały.",
            choices=("basic", "standard", "deep"),
        ),
        TuiItem(
            "toggle",
            "expand_years",
            "Rozwijaj roczniki",
            "Gdy włączone: 05 rozwija do 05 i 2005, a 94 do 94 i 1994 (z zachowaniem zer wiodących).",
        ),
        TuiItem(
            "toggle",
            "provider_rules",
            "Reguły dostawców",
            "Walidacja RFC, Gmail (deduplikacja kropek, 6–30 znaków, brak _), iCloud oraz polskie portale.",
        ),
        TuiItem(
            "text",
            "limit",
            "Limit wyników",
            "Maksymalna liczba wygenerowanych adresów (0 = bez limitu). Chroni przed wybuchem kombinacji.",
        ),

        TuiItem("section", "", "MODUŁY SPRAWDZAJĄCE (INTEGRACJE)", ""),
        TuiItem(
            "toggle",
            "check_ghunt",
            "GHUNT-Masscan (bez Google Maps)",
            "Sprawdza istnienie kont Google (również na @icloud.com, @wp.pl, @op.pl itd.). Wymaga 'ghunt login'.",
        ),
        TuiItem(
            "choice",
            "ghunt_scope",
            "Zakres GHunt",
            "all = wszystkie wygenerowane domeny (zalecane, np. iCloud), google = wyłącznie gmail.com/googlemail.com.",
            choices=("all", "google"),
            indent=2,
            parent_flag="check_ghunt",
        ),
        TuiItem(
            "text",
            "ghunt_delay",
            "Opóźnienie GHunt (s)",
            "Odstęp między zapytaniami do Google (domyślnie 2.0 s — ochrona przed blokadą).",
            indent=2,
            parent_flag="check_ghunt",
        ),
        TuiItem(
            "toggle",
            "check_leaks",
            "Wycieki i infostealery (--leaks)",
            "Darmowe publiczne API bez klucza i bez haseł: LeakCheck, XposedOrNot, Hudson Rock v2, katalog HIBP.",
        ),
        TuiItem(
            "toggle",
            "leaks_hash",
            "Hashuj maile w LeakCheck",
            "Gdy włączone: wysyła skrót SHA-256[:24] zamiast jawnego adresu e-mail (lepsza prywatność).",
            indent=2,
            parent_flag="check_leaks",
        ),
        TuiItem(
            "text",
            "leaks_deep_limit",
            "Limit breach-analytics (XON)",
            "Maks. liczba kandydatów dla głębokiej analityki XposedOrNot (chroni limit 25/godz. i 100/dzień).",
            indent=2,
            parent_flag="check_leaks",
        ),
        TuiItem(
            "toggle",
            "check_user_scanner",
            "user-scanner (mail-only)",
            "Weryfikuje, czy czołówka adresów e-mail jest zarejestrowana w publicznych serwisach (max +23 pkt).",
        ),
        TuiItem(
            "text",
            "us_limit",
            "Limit adresów user-scanner",
            "Maksymalna liczba najlepiej rokujących kandydatów przekazanych do skanu (domyślnie 15).",
            indent=2,
            parent_flag="check_user_scanner",
        ),
        TuiItem(
            "text",
            "us_categories",
            "Kategorie user-scanner",
            "Opcjonalne zawężenie (np. dev,social) — przyspiesza skan. Puste = wszystkie ~207 modułów e-mail.",
            indent=2,
            parent_flag="check_user_scanner",
        ),
        TuiItem(
            "toggle",
            "us_cross_scan",
            "Cross-scan (verified)",
            "Włącza --cross-scan --cross-links verified --cross-depth 1 dla szukania powiązanych pivotów.",
            indent=2,
            parent_flag="check_user_scanner",
        ),
        TuiItem(
            "toggle",
            "check_maigret",
            "Maigret (poszlaka dla -u)",
            "Lokalny skaner nicków (działa tylko gdy podano -u). Mały, ograniczony wpływ na ranking (max +8 pkt).",
        ),
        TuiItem(
            "text",
            "maigret_top_sites",
            "Top serwisy Maigret",
            "Ile najpopularniejszych serwisów sprawdzić dla każdego nicku (domyślnie 150).",
            indent=2,
            parent_flag="check_maigret",
        ),
        TuiItem(
            "toggle",
            "maigret_save_raw",
            "Zapisz surowy raport Maigret",
            "Zachowuje oryginalny plik JSON z maigret obok pliku wyjściowego (-o).",
            indent=2,
            parent_flag="check_maigret",
        ),
        TuiItem(
            "toggle",
            "check_identity",
            "Korelacja tożsamości (--identity)",
            "6 bezkluczowych API: Gravatar v3, keys.openpgp.org, Ubuntu HKP, GitLab, GitHub, Keybase.",
        ),
        TuiItem(
            "text",
            "identity_email_limit",
            "Limit e-maili (--identity)",
            "Maks. liczba kandydatów e-mail kierowana do sprawdzeń per e-mail (domyślnie 25).",
            indent=2,
            parent_flag="check_identity",
        ),
        TuiItem(
            "toggle",
            "identity_github_events",
            "Zdarzenia GitHub PushEvent",
            "Opcjonalnie sprawdza publiczne commity GitHuba (pomija noreply; uwaga na limit 60/godz.).",
            indent=2,
            parent_flag="check_identity",
        ),
        TuiItem(
            "toggle",
            "check_need_api_free",
            "Darmowe klucze API (--need-api-free)",
            "Uruchamia skonfigurowane integracje z 33 darmowych usług (wymaga kluczy; zob. --configure-keys).",
        ),
        TuiItem(
            "toggle",
            "skip_one_time_credits",
            "Oszczędzaj pule jednorazowe",
            "Pomija usługi z jednorazowym limitem startowym (np. RocketReach, Abstract, Enzoic, Serper, WHOIS).",
            indent=2,
            parent_flag="check_need_api_free",
        ),

        TuiItem("section", "", "WYJŚCIE I RAPORT", ""),
        TuiItem(
            "choice",
            "output_format",
            "Format wyjścia",
            "json = pełny raport ze wszystkimi szczegółami, csv = tabela do Excela, txt = lista adresów.",
            choices=("json", "csv", "txt"),
        ),
        TuiItem(
            "text",
            "output_path",
            "Plik wyjściowy (-o)",
            "np. TESTS123/raport.json. Puste = wypisz wyniki bezpośrednio na ekran (stdout).",
        ),
        TuiItem(
            "toggle",
            "use_cache",
            "Używaj lokalnego cache SQLite",
            "Oszczędza limity API i przyspiesza powtórne uruchomienia (budżet XposedOrNot śledzony zawsze).",
        ),

        TuiItem("section", "", "URUCHOMIENIE", ""),
        TuiItem(
            "action",
            "run",
            "▶  URUCHOM SKAN / GENEROWANIE",
            "Zamyka kreator TUI i uruchamia dokładnie to polecenie, które widzisz w podglądzie poniżej.",
        ),
        TuiItem(
            "action",
            "quit",
            "✕  WYJDŹ",
            "Anuluje i wraca do terminala bez uruchamiania skanu.",
        ),
    ]


def validate_state(state: TuiState) -> str | None:
    """Sprawdza poprawność pól; zwraca komunikat błędu po polsku lub None."""
    if not state.has_any_identity_input():
        return "Podaj przynajmniej imię, nazwisko, username (-u) lub słowo kluczowe."

    if state.preset == "custom" and not _split_tokens(state.custom_domains):
        return "Wybrano preset 'custom' — wpisz przynajmniej jedną domenę w polu 'Własne domeny'."

    try:
        lim = int(state.limit.strip() or "0")
        if lim < 0:
            return "Limit wyników nie może być ujemny."
    except ValueError:
        return "Limit wyników musi być liczbą całkowitą (np. 500 lub 0)."

    if state.check_ghunt:
        try:
            d = float(state.ghunt_delay.strip().replace(",", ".") or "2.0")
            if d < 0:
                return "Opóźnienie GHunt nie może być ujemne."
        except ValueError:
            return "Opóźnienie GHunt musi być liczbą (np. 2.0)."

    if state.check_leaks:
        try:
            dl = int(state.leaks_deep_limit.strip() or "20")
            if dl < 0:
                return "Limit breach-analytics nie może być ujemny."
        except ValueError:
            return "Limit breach-analytics musi być liczbą całkowitą."

    if state.check_user_scanner:
        try:
            ul = int(state.us_limit.strip() or "15")
            if ul < 0:
                return "Limit user-scanner nie może być ujemny."
        except ValueError:
            return "Limit user-scanner musi być liczbą całkowitą."

    if state.check_maigret:
        try:
            ts = int(state.maigret_top_sites.strip() or "150")
            if ts < 1:
                return "Liczba serwisów Maigret musi być >= 1."
        except ValueError:
            return "Liczba serwisów Maigret musi być liczbą całkowitą."

    return None


def build_argv_from_state(state: TuiState) -> list[str]:
    """Konwertuje stan formularza TUI na listę argumentów CLI dla `cli.main`."""
    argv: list[str] = []

    firsts = _split_tokens(state.first_names)
    if firsts:
        argv.extend(["-f", *firsts])

    lasts = _split_tokens(state.last_names)
    if lasts:
        argv.extend(["-l", *lasts])

    for uname in _split_tokens(state.usernames):
        argv.extend(["-u", uname])

    keywords = _split_tokens(state.keywords)
    if keywords:
        argv.extend(["-k", *keywords])

    numbers = _split_tokens(state.numbers)
    if numbers:
        argv.extend(["-n", *numbers])

    if state.preset != "custom":
        argv.extend(["-p", state.preset])
    if state.popular_only:
        argv.append("--popular-only")

    custom_domains = _split_tokens(state.custom_domains)
    if custom_domains:
        argv.extend(["-d", *custom_domains])

    if state.depth != "standard":
        argv.extend(["--depth", state.depth])
    if state.scan_profile != "medium":
        argv.extend(["--scan-profile", state.scan_profile])
    if state.proxy_url.strip():
        argv.extend(["--proxy", state.proxy_url.strip()])
    if not state.expand_years:
        argv.append("--no-expand-years")
    if not state.provider_rules:
        argv.append("--no-provider-rules")

    lim_str = state.limit.strip()
    if lim_str and lim_str != "5000":
        argv.extend(["--limit", lim_str])

    if state.check_ghunt:
        argv.append("--check-ghunt")
        if state.ghunt_scope != "all":
            argv.extend(["--ghunt-scope", state.ghunt_scope])
        gd = state.ghunt_delay.strip().replace(",", ".")
        if gd and float(gd) != 2.0:
            argv.extend(["--ghunt-delay", gd])

    if state.check_leaks:
        argv.append("--leaks")
        if not state.leaks_hash:
            argv.append("--leaks-no-hash")
        dl = state.leaks_deep_limit.strip()
        if dl and dl != "20":
            argv.extend(["--leaks-deep-limit", dl])

    if state.check_user_scanner:
        argv.append("--user-scanner")
        ul = state.us_limit.strip()
        if ul and ul != "15":
            argv.extend(["--user-scanner-limit", ul])
        cats = ",".join(_split_tokens(state.us_categories))
        if cats:
            argv.extend(["--user-scanner-categories", cats])
        if state.us_cross_scan:
            argv.append("--user-scanner-cross-scan")

    if state.check_maigret:
        argv.append("--maigret")
        ts = state.maigret_top_sites.strip()
        if ts and ts != "150":
            argv.extend(["--maigret-top-sites", ts])
        if state.maigret_save_raw:
            argv.append("--maigret-save-raw")

    if state.check_identity:
        argv.append("--identity")
        il = state.identity_email_limit.strip()
        if il and il != "25":
            argv.extend(["--identity-email-limit", il])
        if state.identity_github_events:
            argv.append("--identity-github-events")

    if state.check_need_api_free:
        argv.append("--need-api-free")
        if state.skip_one_time_credits:
            argv.append("--skip-one-time-credits")

    if not state.use_cache:
        argv.append("--no-cache")

    if state.output_format != "txt":
        argv.extend(["--format", state.output_format])

    if state.output_path.strip():
        argv.extend(["-o", state.output_path.strip()])

    return argv


def format_command_preview(state: TuiState) -> str:
    """Buduje czytelny podgląd równoważnego polecenia CLI."""
    try:
        argv = build_argv_from_state(state)
    except ValueError:
        argv = []
    if not argv:
        return "namesur"
    return "namesur " + " ".join(shlex.quote(tok) for tok in argv)


# ─────────────────────────────────────────────────────────────
#  Warstwa renderowania curses
# ─────────────────────────────────────────────────────────────

def _init_colors() -> dict[str, int]:
    pairs = {
        "default": 0,
        "header": 0,
        "section": 0,
        "selected": 0,
        "enabled": 0,
        "disabled": 0,
        "muted": 0,
        "status_err": 0,
        "status_ok": 0,
        "action": 0,
    }
    if not curses.has_colors():
        return pairs
    try:
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_BLACK, curses.COLOR_CYAN)
        curses.init_pair(2, curses.COLOR_CYAN, -1)
        curses.init_pair(3, curses.COLOR_BLACK, curses.COLOR_WHITE)
        curses.init_pair(4, curses.COLOR_GREEN, -1)
        curses.init_pair(5, curses.COLOR_RED, -1)
        curses.init_pair(6, curses.COLOR_YELLOW, -1)
        curses.init_pair(7, curses.COLOR_WHITE, curses.COLOR_BLUE)
        pairs.update(
            {
                "header": curses.color_pair(1) | curses.A_BOLD,
                "section": curses.color_pair(2) | curses.A_BOLD,
                "selected": curses.color_pair(3) | curses.A_BOLD,
                "enabled": curses.color_pair(4) | curses.A_BOLD,
                "disabled": curses.color_pair(5),
                "muted": curses.A_DIM,
                "status_err": curses.color_pair(5) | curses.A_BOLD,
                "status_ok": curses.color_pair(4) | curses.A_BOLD,
                "action": curses.color_pair(7) | curses.A_BOLD,
            }
        )
    except curses.error:
        pass
    return pairs


def _safe_addstr(win: Any, y: int, x: int, text: str, attr: int = 0) -> None:
    max_y, max_x = win.getmaxyx()
    if y < 0 or y >= max_y or x < 0 or x >= max_x:
        return
    available = max_x - x - 1
    if available <= 0:
        return
    try:
        win.addstr(y, x, text[:available], attr)
    except curses.error:
        pass


def _prompt_inline_text(stdscr: Any, label: str, initial: str, colors: dict[str, int]) -> str | None:
    """Prosty pasek edycji tekstu u dołu ekranu (obsługuje polskie znaki UTF-8)."""
    max_y, max_x = stdscr.getmaxyx()
    bar_y = max(0, max_y - 2)
    buf = list(initial)

    try:
        curses.curs_set(1)
    except curses.error:
        pass

    try:
        while True:
            stdscr.move(bar_y, 0)
            stdscr.clrtoeol()
            prompt = f"Edycja [{label}] (ENTER zapisz, ESC anuluj): "
            _safe_addstr(stdscr, bar_y, 0, prompt, colors["header"])
            val_x = min(max_x - 2, len(prompt))
            shown = "".join(buf)
            max_val_w = max(1, max_x - val_x - 2)
            if len(shown) > max_val_w:
                shown = shown[-max_val_w:]
            _safe_addstr(stdscr, bar_y, val_x, shown, curses.A_BOLD)
            stdscr.move(bar_y, min(max_x - 2, val_x + len(shown)))
            stdscr.refresh()

            try:
                ch = stdscr.get_wch()
            except curses.error:
                continue

            if ch == "\x1b":  # ESC
                return None
            if ch in ("\n", "\r", curses.KEY_ENTER):
                return "".join(buf).strip()
            if ch in ("\x7f", "\b", curses.KEY_BACKSPACE):
                if buf:
                    buf.pop()
                continue
            if isinstance(ch, str) and ch.isprintable():
                buf.append(ch)
    finally:
        try:
            curses.curs_set(0)
        except curses.error:
            pass


def _item_display(item: TuiItem, state: TuiState) -> str:
    prefix = " " * item.indent
    if item.kind == "section":
        return f"── {item.label} ──"
    if item.kind == "action":
        return f"{prefix}{item.label}"
    if item.kind == "toggle":
        val = bool(getattr(state, item.key))
        box = "[x]" if val else "[ ]"
        return f"{prefix}{box} {item.label}"
    if item.kind == "choice":
        val = str(getattr(state, item.key))
        return f"{prefix}{item.label:<30} < {val} >"
    val = str(getattr(state, item.key))
    shown = val if val else "(puste)"
    return f"{prefix}{item.label:<30} : {shown}"


def _visible_items(all_items: list[TuiItem], state: TuiState) -> list[TuiItem]:
    """Ukrywa pod-opcje wyłączonych integracji, żeby widok był przejrzysty."""
    visible: list[TuiItem] = []
    for item in all_items:
        if item.parent_flag and not bool(getattr(state, item.parent_flag)):
            continue
        visible.append(item)
    return visible


def _cycle_choice(item: TuiItem, state: TuiState, step: int = 1) -> None:
    if not item.choices:
        return
    current = str(getattr(state, item.key))
    idx = item.choices.index(current) if current in item.choices else 0
    next_val = item.choices[(idx + step) % len(item.choices)]
    setattr(state, item.key, next_val)


def _curses_main(stdscr: Any, initial_state: TuiState) -> list[str] | None:
    curses.noecho()
    curses.cbreak()
    stdscr.keypad(True)
    try:
        curses.curs_set(0)
    except curses.error:
        pass

    colors = _init_colors()
    state = initial_state
    all_items = build_menu_items()
    cursor_idx = 0
    scroll_top = 0
    status_msg = "Wpisz dane osoby (np. Imię/Nazwisko lub -u), zaznacz moduły i naciśnij R."
    status_is_err = False

    def _selectable_indices(items: list[TuiItem]) -> list[int]:
        return [i for i, it in enumerate(items) if it.kind != "section"]

    items = _visible_items(all_items, state)
    sel = _selectable_indices(items)
    cursor_idx = sel[0] if sel else 0

    while True:
        items = _visible_items(all_items, state)
        sel = _selectable_indices(items)
        if cursor_idx >= len(items) or items[cursor_idx].kind == "section":
            cursor_idx = min(sel, key=lambda idx: abs(idx - cursor_idx)) if sel else 0

        max_y, max_x = stdscr.getmaxyx()
        stdscr.erase()

        # Nagłówek (tytuł + zawijane ostrzeżenie rate limiting + legenda)
        title = " namesur TUI — Interaktywny generator i ranker e-mail (OSINT) "
        _safe_addstr(stdscr, 0, 0, title.ljust(max_x), colors["header"])
        wrap_w = max(20, max_x - 3)
        warn_lines = textwrap.wrap(f"⚠ {RATE_LIMIT_NOTICE_SHORT}", width=wrap_w)[:2]
        row = 1
        for wline in warn_lines:
            _safe_addstr(stdscr, row, 1, wline, colors["status_err"])
            row += 1
        legend = " ↑↓ Ruch │ SPACE Zaznacz │ ENTER Edytuj │ ←→ Zmień │ F Full-Run │ R Uruchom │ Q Wyjdź"
        _safe_addstr(stdscr, row, 0, legend, colors["muted"])

        # Stopka (5 linii: separator, opis, podgląd polecenia, separator, status)
        footer_height = 5
        list_top = row + 1
        list_bottom = max(list_top + 1, max_y - footer_height)
        list_height = list_bottom - list_top

        if cursor_idx < scroll_top:
            scroll_top = cursor_idx
        elif cursor_idx >= scroll_top + list_height:
            scroll_top = cursor_idx - list_height + 1

        # Lista pozycji
        for row_offset in range(list_height):
            idx = scroll_top + row_offset
            if idx >= len(items):
                break
            item = items[idx]
            y = list_top + row_offset
            line = _item_display(item, state)

            if item.kind == "section":
                _safe_addstr(stdscr, y, 1, line, colors["section"])
                continue

            is_selected = idx == cursor_idx
            if is_selected:
                marker = "▸ "
                _safe_addstr(stdscr, y, 0, f"{marker}{line}".ljust(max_x - 1), colors["selected"])
            else:
                attr = 0
                if item.kind == "toggle":
                    attr = colors["enabled"] if getattr(state, item.key) else colors["muted"]
                elif item.kind == "action" and item.key == "run":
                    attr = colors["enabled"]
                elif item.kind == "action" and item.key == "quit":
                    attr = colors["disabled"]
                _safe_addstr(stdscr, y, 2, line, attr)

        # Wskaźnik przewijania
        if scroll_top > 0:
            _safe_addstr(stdscr, list_top, max_x - 3, "▲", colors["muted"])
        if scroll_top + list_height < len(items):
            _safe_addstr(stdscr, list_bottom - 1, max_x - 3, "▼", colors["muted"])

        # Dolny panel: opis opcji + podgląd polecenia CLI + status
        active = items[cursor_idx]
        _safe_addstr(stdscr, list_bottom, 0, "─" * max_x, colors["muted"])
        _safe_addstr(stdscr, list_bottom + 1, 1, f"Opis: {active.description}", curses.A_NORMAL)
        preview = format_command_preview(state)
        _safe_addstr(stdscr, list_bottom + 2, 1, f"CLI : {preview}", colors["section"])
        _safe_addstr(stdscr, list_bottom + 3, 0, "─" * max_x, colors["muted"])
        status_attr = colors["status_err"] if status_is_err else colors["status_ok"]
        _safe_addstr(stdscr, list_bottom + 4, 1, status_msg, status_attr)

        stdscr.refresh()

        try:
            key = stdscr.getch()
        except KeyboardInterrupt:
            return None

        if key in (ord("q"), ord("Q"), 27):  # q / ESC
            return None

        if key in (curses.KEY_UP, ord("k")):
            prev = [i for i in sel if i < cursor_idx]
            if prev:
                cursor_idx = prev[-1]
            elif sel:
                cursor_idx = sel[-1]
            continue

        if key in (curses.KEY_DOWN, ord("j")):
            nxt = [i for i in sel if i > cursor_idx]
            if nxt:
                cursor_idx = nxt[0]
            elif sel:
                cursor_idx = sel[0]
            continue

        if key in (ord("f"), ord("F")):
            state.depth = "deep"
            if not _split_tokens(state.custom_domains):
                state.preset = "all"
            state.limit = "50"
            state.check_ghunt = True
            state.ghunt_scope = "all"
            state.check_leaks = True
            state.leaks_deep_limit = "25"
            state.check_user_scanner = True
            state.us_limit = "25"
            state.us_cross_scan = True
            state.check_maigret = True
            state.maigret_top_sites = "300"
            state.check_identity = True
            state.identity_email_limit = "25"
            state.output_format = "json"
            status_is_err = False
            status_msg = "Włączono preset FULL RUN (wszystkie moduły, depth=deep, limit=50, format=json)."
            continue

        if key in (ord("r"), ord("R")):
            err = validate_state(state)
            if err:
                status_msg = f"Błąd: {err}"
                status_is_err = True
            else:
                return build_argv_from_state(state)
            continue

        if key == curses.KEY_LEFT and active.kind == "choice":
            _cycle_choice(active, state, step=-1)
            status_is_err = False
            status_msg = f"Zmieniono '{active.label}' na: {getattr(state, active.key)}"
            continue

        if key == curses.KEY_RIGHT and active.kind == "choice":
            _cycle_choice(active, state, step=1)
            status_is_err = False
            status_msg = f"Zmieniono '{active.label}' na: {getattr(state, active.key)}"
            continue

        if key == ord(" "):
            if active.kind == "toggle":
                new_val = not bool(getattr(state, active.key))
                setattr(state, active.key, new_val)
                status_is_err = False
                status_msg = f"{active.label}: {'WŁĄCZONE' if new_val else 'WYŁĄCZONE'}"
            elif active.kind == "choice":
                _cycle_choice(active, state, step=1)
                status_is_err = False
                status_msg = f"Zmieniono '{active.label}' na: {getattr(state, active.key)}"
            continue

        if key in (10, 13, curses.KEY_ENTER):
            if active.kind == "toggle":
                new_val = not bool(getattr(state, active.key))
                setattr(state, active.key, new_val)
                status_is_err = False
                status_msg = f"{active.label}: {'WŁĄCZONE' if new_val else 'WYŁĄCZONE'}"
            elif active.kind == "choice":
                _cycle_choice(active, state, step=1)
                status_is_err = False
                status_msg = f"Zmieniono '{active.label}' na: {getattr(state, active.key)}"
            elif active.kind == "text":
                current = str(getattr(state, active.key))
                updated = _prompt_inline_text(stdscr, active.label, current, colors)
                if updated is not None:
                    setattr(state, active.key, updated)
                    status_is_err = False
                    status_msg = f"Zapisano '{active.label}'."
            elif active.kind == "action":
                if active.key == "quit":
                    return None
                err = validate_state(state)
                if err:
                    status_msg = f"Błąd: {err}"
                    status_is_err = True
                else:
                    return build_argv_from_state(state)


def run_tui(initial_state: TuiState | None = None) -> list[str] | None:
    """Uruchamia TUI i zwraca zbudowane argumenty CLI lub `None` przy anulowaniu."""
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise RuntimeError(
            "Interfejs TUI (--ui) wymaga interaktywnego terminala (TTY). "
            "Użyj flag CLI lub -i / --interactive."
        )
    state = initial_state or TuiState()
    return curses.wrapper(_curses_main, state)
