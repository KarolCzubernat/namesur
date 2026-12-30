"""Lekka warstwa internacjonalizacji (EN domyślnie, `--pl` dla języka polskiego).

Czysta biblioteka standardowa Pythona 3.10+.
Konfiguracja pierwszego uruchomienia zapisywana jest w:
  ~/.config/namesur_osint/settings.json  (Windows: %APPDATA%\\namesur_osint\\settings.json)
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Sequence

SUPPORTED_LANGS: tuple[str, ...] = ("en", "pl")
DEFAULT_LANG = "en"

_ACTIVE_LANG: str = DEFAULT_LANG

SETTINGS_FILE: Path = (
    Path(os.environ["APPDATA"]) / "namesur_osint" / "settings.json"
    if os.name == "nt" and os.environ.get("APPDATA")
    else Path.home() / ".config" / "namesur_osint" / "settings.json"
)


def get_lang() -> str:
    """Zwraca aktywny kod języka (`'en'` lub `'pl'`)."""
    return _ACTIVE_LANG


def is_pl() -> bool:
    """Zwraca `True`, gdy aktywnym językiem jest polski."""
    return _ACTIVE_LANG == "pl"


def set_lang(lang: str) -> str:
    """Ustawia aktywny język interfejsu (domyślnie `'en'`)."""
    global _ACTIVE_LANG
    cleaned = str(lang or "").strip().lower()
    _ACTIVE_LANG = "pl" if cleaned == "pl" else "en"
    return _ACTIVE_LANG


def tr(en: str, pl: str) -> str:
    """Zwraca tekst angielski (domyślny) lub polski (dla `--pl`)."""
    return pl if _ACTIVE_LANG == "pl" else en


def load_saved_lang(settings_path: Path | None = None) -> str | None:
    """Wczytuje zapisany język z pliku ustawień użytkownika lub zwraca `None`."""
    path = settings_path or SETTINGS_FILE
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        lang = str(data.get("lang") or "").strip().lower()
        if lang in SUPPORTED_LANGS:
            return lang
    except Exception:
        return None
    return None


def save_lang(lang: str, settings_path: Path | None = None) -> None:
    """Zapisuje wybrany język do pliku ustawień użytkownika."""
    path = settings_path or SETTINGS_FILE
    norm = "pl" if str(lang).strip().lower() == "pl" else "en"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        existing: dict[str, object] = {}
        if path.is_file():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
            except Exception:
                existing = {}
        existing["lang"] = norm
        path.write_text(json.dumps(existing, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass


def resolve_initial_lang(
    argv_list: Sequence[str],
    *,
    settings_path: Path | None = None,
    allow_prompt: bool = True,
) -> str:
    """Ustala język uruchomienia:

    1. Flaga `--pl` ma zawsze najwyższy priorytet (tylko dla bieżącego uruchomienia).
    2. W przeciwnym razie wczytuje zapisany język z `settings.json`.
    3. Przy pierwszym uruchomieniu w interaktywnym TTY pyta raz o język (Enter = English).
    4. W trybie nieinteraktywnym/domyślnym zawsze wybiera `'en'`.
    """
    if "--pl" in argv_list:
        return set_lang("pl")

    saved = load_saved_lang(settings_path)
    if saved in SUPPORTED_LANGS:
        return set_lang(saved)

    if (
        allow_prompt
        and "--non-interactive" not in argv_list
        and "--dry-run" not in argv_list
        and "--quiet" not in argv_list
        and "-q" not in argv_list
        and "--doctor" not in argv_list
        and "--keys-status" not in argv_list
        and "--verify-keys" not in argv_list
        and "--version" not in argv_list
        and "--help" not in argv_list
        and "-h" not in argv_list
        and sys.stdin.isatty()
        and sys.stdout.isatty()
        and not (settings_path is None and os.environ.get("PYTEST_CURRENT_TEST"))
    ):
        try:
            print("First-time setup — select default interface language:", file=sys.stderr)
            print("  [1] English (default)", file=sys.stderr)
            print("  [2] Polski (or pass --pl anytime)", file=sys.stderr)
            choice = input("Choice [1/2]: ").strip()
            chosen = "pl" if choice == "2" else "en"
            save_lang(chosen, settings_path)
            return set_lang(chosen)
        except (EOFError, KeyboardInterrupt):
            return set_lang(DEFAULT_LANG)

    return set_lang(DEFAULT_LANG)


def translate_status_value(value: str) -> str:
    """Tłumaczy wewnętrzne etykiety statusów na angielski (gdy aktywny jest EN)."""
    if is_pl():
        return value
    mapping = {
        "potwierdzone_wysoko": "confirmed_high",
        "prawdopodobne": "likely",
        "brak_sygnałów": "no_signals",
        "niedostarczalny": "undeliverable",
        "niepełny_skan": "incomplete_scan",
        "wysokie": "high",
        "średnie": "medium",
        "niskie": "low",
        "brak_trafień": "no_hits",
        "nie_sprawdzono": "not_checked",
        "pominięto": "skipped",
    }
    return mapping.get(value, value)


def translate_reason_text(text: str) -> str:
    """Tłumaczy komunikaty powodów/ostrzeżeń z modułów na angielski (gdy aktywny jest EN)."""
    if is_pl():
        return text
    replacements = (
        ("GHunt potwierdził istniejące konto Google.", "GHunt confirmed an existing Google account."),
        ("Zweryfikowany klucz OpenPGP na keys.openpgp.org.", "Verified OpenPGP key found on keys.openpgp.org."),
        ("Aktywny profil Gravatar v3 dla tego adresu.", "Active Gravatar v3 profile found for this email."),
        ("Domena catch-all — sam status SMTP nie dowodzi istnienia skrzynki.", "Catch-all domain — SMTP valid alone does not prove mailbox existence."),
        ("Weryfikacja dostarczalności SMTP: skrzynka aktywna (valid).", "SMTP deliverability check: mailbox active (valid)."),
        ("Zarejestrowany w ", "Registered on "),
        (" publicznych serwisach (user-scanner).", " public services (user-scanner)."),
        (" serwisie (user-scanner).", " service (user-scanner)."),
        ("Adres występował w ", "Email appeared in "),
        (" historycznych wyciekach.", " historical breach(es)."),
        ("Brak rekordów MX (martwa_domena) — sprawdzono nadal historyczne bazy wycieków.", "No MX records (dead domain) — historical breach databases were still checked."),
    )
    out = text
    for pl_s, en_s in replacements:
        out = out.replace(pl_s, en_s)
    return out
