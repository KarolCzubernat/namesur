"""Modele danych (dataclasses i wyliczenia) dla generatora adresów e-mail."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

RATE_LIMIT_NOTICE_SHORT = (
    "UWAGA (Rate Limiting): Pierwszy skan zwykle działa najlepiej — kolejne z tego samego IP "
    "mogą dawać gorsze wyniki (HTTP 429/blokady). Zaleca się zmianę IP (VPN/proxy) przy częstszych testach."
)

RATE_LIMIT_NOTICE = (
    "UWAGA — RATE LIMITING I OCHRONA IP:\n"
    "  Narzędzie wysyła wiele zapytań do publicznych API i serwisów. Pierwszy skan zazwyczaj\n"
    "  działa najlepiej, natomiast wielokrotne uruchamianie z tego samego adresu IP może\n"
    "  spowodować rate limiting (HTTP 429), znacznie gorsze/niepełne wyniki albo tymczasową\n"
    "  blokadę/blacklistowanie IP. Przy powtórnych testach zaleca się zmianę adresu IP\n"
    "  (np. przez zaufany VPN lub proxy) oraz korzystanie z lokalnego cache i rozsądnych limitów."
)


RATE_LIMIT_NOTICE_EN = (
    "NOTICE — RATE LIMITING & IP PROTECTION:\n"
    "  This tool sends many requests to public APIs and services. The first scan usually\n"
    "  works best; repeated runs from the same IP address may trigger rate limiting\n"
    "  (HTTP 429), degraded/incomplete results, or temporary IP blocking. For repeated\n"
    "  tests, consider switching IP (trusted VPN or single --proxy) and using the local cache."
)

RATE_LIMIT_NOTICE_SHORT_EN = (
    "NOTICE (Rate Limiting): First scan usually works best — repeated runs from the same IP "
    "may return degraded results (HTTP 429/blocks). Consider using a VPN or single proxy."
)


def get_rate_limit_notice() -> str:
    """Zwraca ostrzeżenie o rate limitingu w aktywnym języku (domyślnie EN, `--pl` dla PL)."""
    from namesur.i18n import is_pl

    return RATE_LIMIT_NOTICE if is_pl() else RATE_LIMIT_NOTICE_EN


def get_rate_limit_notice_short() -> str:
    from namesur.i18n import is_pl

    return RATE_LIMIT_NOTICE_SHORT if is_pl() else RATE_LIMIT_NOTICE_SHORT_EN


class DepthLevel(str, Enum):
    """Poziom szczegółowości generowania permutacji."""

    BASIC = "basic"
    STANDARD = "standard"
    DEEP = "deep"


class OutputFormat(str, Enum):
    """Obsługiwane formaty wyjściowe."""

    TXT = "txt"
    CSV = "csv"
    JSON = "json"
    HTML = "html"


@dataclass(frozen=True)
class TokenVariant:
    """Znormalizowany wariant tokenu wraz z wagą priorytetu.

    Pole ``priority`` określa jak bardzo naturalna jest dana forma
    (0 = najwyższy priorytet, większa wartość = niższy priorytet).
    """

    value: str
    priority: int = 0
    initials: str = ""


@dataclass(frozen=True)
class LocalCandidate:
    """Surowy kandydat na część lokalną adresu e-mail (przed domeną)."""

    local_part: str
    pattern: str
    score: int


@dataclass(frozen=True)
class EmailResult:
    """Końcowy, zweryfikowany i zrankowany wynik permutacji."""

    email: str
    local_part: str
    domain: str
    pattern: str
    score: int
    pattern_type: str = "generated"
    source_username: str | None = None


@dataclass(frozen=True)
class GenerationInput:
    """Zestaw parametrów wejściowych przekazanych do generatora."""

    first_names: tuple[str, ...] = ()
    last_names: tuple[str, ...] = ()
    keywords: tuple[str, ...] = ()
    numbers: tuple[str, ...] = ()
    usernames: tuple[str, ...] = ()
    domains: tuple[str, ...] = ()
    depth: DepthLevel = DepthLevel.STANDARD
    expand_years: bool = True
    validate_providers: bool = True
    limit: int = 5000
    pivot_year: int | None = None


@dataclass
class GenerationResult:
    """Wynik generowania wraz z metadanymi statystycznymi."""

    emails: list[EmailResult] = field(default_factory=list)
    total_raw: int = 0
    total_valid_unique: int = 0
    estimated_raw: int = 0
    truncated: bool = False
