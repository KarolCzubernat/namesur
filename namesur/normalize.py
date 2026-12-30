"""Czyszczenie, transliteracja, normalizacja Unicode i rozwijanie tokenów."""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime

from namesur.models import TokenVariant

POLISH_TRANSLITERATION = str.maketrans(
    {
        "ą": "a",
        "ć": "c",
        "ę": "e",
        "ł": "l",
        "ń": "n",
        "ó": "o",
        "ś": "s",
        "ź": "z",
        "ż": "z",
        "Ą": "a",
        "Ć": "c",
        "Ę": "e",
        "Ł": "l",
        "Ń": "n",
        "Ó": "o",
        "Ś": "s",
        "Ź": "z",
        "Ż": "z",
        # Dodatkowe popularne znaki europejskie nie rozkładające się przez NFKD
        "ß": "ss",
        "ø": "o",
        "Ø": "o",
        "đ": "d",
        "Đ": "d",
        "æ": "ae",
        "Æ": "ae",
        "œ": "oe",
        "Œ": "oe",
    }
)

_COMPOUND_SPLIT_RE = re.compile(r"[\s\-_]+")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_LIST_SPLIT_RE = re.compile(r"[,;]+")
_DIGITS_RE = re.compile(r"\d+")


def split_raw_values(values: list[str] | tuple[str, ...]) -> list[str]:
    """Rozdziela wartości przekazane z przecinkami/średnikami i usuwa puste wpisy."""
    result: list[str] = []
    for raw in values:
        if not raw:
            continue
        for chunk in _LIST_SPLIT_RE.split(raw):
            cleaned = chunk.strip()
            if cleaned:
                result.append(cleaned)
    return result


def normalize_text(text: str) -> str:
    """Normalizuje tekst: małe litery, transliteracja PL i ASCII NFKD.

    Zachowuje myślniki i spacje wyłącznie do późniejszego rozbicia członów.
    """
    translated = text.strip().lower().translate(POLISH_TRANSLITERATION)
    decomposed = unicodedata.normalize("NFKD", translated)
    ascii_only = decomposed.encode("ascii", "ignore").decode("ascii")
    return ascii_only


def clean_alnum(text: str) -> str:
    """Zwraca ciąg małych liter ASCII i cyfr (bez spacji i znaków specjalnych)."""
    return _NON_ALNUM_RE.sub("", normalize_text(text))


def expand_name_tokens(raw_values: list[str] | tuple[str, ...]) -> list[TokenVariant]:
    """Normalizuje imiona/nazwiska z obsługą form dwuczłonowych.

    Dla np. ``Nowak-Kowalski`` zwraca kolejno (po deduplikacji):
    - formę łączoną: ``nowakkowalski`` (priorytet 0, inicjały ``nk``)
    - poszczególne człony: ``nowak``, ``kowalski`` (priorytet 1)
    - formę z myślnikiem: ``nowak-kowalski`` (priorytet 2, inicjały ``n``)
    """
    seen: dict[str, TokenVariant] = {}

    def _add(value: str, priority: int, initials: str = "") -> None:
        if not value:
            return
        init = initials or value[0]
        existing = seen.get(value)
        if existing is None or priority < existing.priority:
            seen[value] = TokenVariant(value=value, priority=priority, initials=init)

    for raw in split_raw_values(raw_values):
        normalized = normalize_text(raw)
        if not normalized:
            continue

        raw_parts = _COMPOUND_SPLIT_RE.split(normalized)
        parts = [_NON_ALNUM_RE.sub("", part) for part in raw_parts]
        parts = [p for p in parts if p]

        if not parts:
            continue

        if len(parts) == 1:
            _add(parts[0], priority=0, initials=parts[0][0])
        else:
            joined = "".join(parts)
            compound_initials = "".join(part[0] for part in parts)
            _add(joined, priority=0, initials=compound_initials)
            for part in parts:
                _add(part, priority=1, initials=part[0])
            hyphenated = "-".join(parts)
            _add(hyphenated, priority=2, initials=parts[0][0])

    return sorted(seen.values(), key=lambda item: (item.priority, item.value))


def expand_keyword_tokens(raw_values: list[str] | tuple[str, ...]) -> list[TokenVariant]:
    """Normalizuje słowa kluczowe (obsługuje też frazy ze spacją/myślnikiem)."""
    seen: dict[str, TokenVariant] = {}

    def _add(value: str, priority: int) -> None:
        if not value:
            return
        existing = seen.get(value)
        if existing is None or priority < existing.priority:
            seen[value] = TokenVariant(value=value, priority=priority, initials=value[0])

    for raw in split_raw_values(raw_values):
        normalized = normalize_text(raw)
        if not normalized:
            continue
        raw_parts = _COMPOUND_SPLIT_RE.split(normalized)
        parts = [_NON_ALNUM_RE.sub("", part) for part in raw_parts]
        parts = [p for p in parts if p]
        if not parts:
            continue
        if len(parts) == 1:
            _add(parts[0], priority=0)
        else:
            _add("".join(parts), priority=0)
            for part in parts:
                _add(part, priority=1)

    return sorted(seen.values(), key=lambda item: (item.priority, item.value))


def expand_numbers(
    raw_values: list[str] | tuple[str, ...],
    expand_years: bool = True,
    pivot_year: int | None = None,
) -> list[TokenVariant]:
    """Czyści liczby/fragmenty dat i opcjonalnie rozwija roczniki.

    Zachowuje zera wiodące (np. ``"05"`` pozostaje ``"05"``).
    Przy włączonym ``expand_years``:
    - dwucyfrowe wartości ``00..99`` rozwijane są do ``20XX`` (gdy ``<= pivot``)
      lub ``19XX`` (gdy ``> pivot``), np. ``05`` -> ``05``, ``2005``;
      ``94`` -> ``94``, ``1994``.
    - czterocyfrowe roczniki ``1900..2099`` rozwijane są także do końcówki
      dwucyfrowej (np. ``2005`` -> ``2005``, ``05``).
    """
    if pivot_year is None:
        pivot_year = datetime.now().year % 100

    seen: dict[str, TokenVariant] = {}

    def _add(value: str, priority: int) -> None:
        if not value:
            return
        existing = seen.get(value)
        if existing is None or priority < existing.priority:
            seen[value] = TokenVariant(value=value, priority=priority, initials=value[0])

    for raw in split_raw_values(raw_values):
        for match in _DIGITS_RE.findall(raw):
            _add(match, priority=0)
            if not expand_years:
                continue

            if len(match) == 2:
                year_num = int(match)
                century = "20" if year_num <= pivot_year else "19"
                _add(f"{century}{match}", priority=1)
            elif len(match) == 4 and (match.startswith("19") or match.startswith("20")):
                _add(match[2:], priority=1)

    return sorted(seen.values(), key=lambda item: (item.priority, item.value))


_USERNAME_ALLOWED_RE = re.compile(r"[^a-z0-9._-]+")
_TRAILING_DIGITS_RE = re.compile(r"\d+$")

COMMON_USERNAME_ROOTS: frozenset[str] = frozenset(
    {
        "jan", "janek", "adam", "anna", "ania", "kasia", "katarzyna", "piotr",
        "piotrek", "pawel", "marek", "tomek", "tomasz", "michal", "krzysiek",
        "krzysztof", "kuba", "jakub", "magda", "ola", "karol", "lukasz",
        "marcin", "maciek", "maciej", "mateusz", "bartek", "rafal", "daniel",
        "dawid", "kamil", "wojtek", "wojciech", "marta", "julia", "zuzia",
        "john", "mike", "alex", "alexis", "david", "chris", "mark", "paul",
        "user", "admin", "test", "info", "kontakt", "contact", "mail", "hello",
        "biuro", "pomoc", "guest", "demo", "root", "player", "gamer", "name",
        "nick", "login", "konto", "account", "abc", "qwerty", "asdf", "xxx",
    }
)


def normalize_username(raw: str) -> str:
    """Normalizuje pojedynczy username do części lokalnej e-maila.

    Zamienia na małe litery, wykonuje transliterację polskich znaków i NFKD,
    usuwa spacje brzegowe oraz niedozwolone znaki, ale **zachowuje** cyfry
    i separatory ``.``, ``_``, ``-``.
    """
    ascii_text = normalize_text(raw).lstrip("@").strip()
    cleaned = _USERNAME_ALLOWED_RE.sub("", ascii_text)
    return cleaned.strip("._-")


def expand_usernames(raw_values: list[str] | tuple[str, ...]) -> list[str]:
    """Rozdziela, normalizuje i deduplikuje listę username'ów (zachowując kolejność)."""
    seen: dict[str, None] = {}
    for raw in split_raw_values(raw_values):
        for piece in raw.split():
            norm = normalize_username(piece)
            if norm:
                seen.setdefault(norm, None)
    return list(seen.keys())


def is_common_username(username: str) -> bool:
    """Heurystyka wykrywająca krótkie lub pospolite nicki (wysokie ryzyko kolizji)."""
    norm = normalize_username(username)
    if not norm:
        return True
    if len(norm) <= 4 or norm.isdigit():
        return True
    root = _TRAILING_DIGITS_RE.sub("", norm).strip("._-")
    if root in COMMON_USERNAME_ROOTS:
        return True
    if len(root) <= 3 and len(norm) <= 6:
        return True
    return False

