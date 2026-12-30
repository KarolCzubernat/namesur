"""Modele danych dla podsystemu sprawdzania wycieków i typowania kandydatów."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ALL_LEAK_PROVIDERS: tuple[str, ...] = (
    "leakcheck",
    "xposedornot",
    "hudsonrock",
    "hibp_catalog",
)

# Statusy pojedynczego dostawcy:
# "hit" | "not_found" | "error" | "rate_limited" | "skipped_quota" | "disabled"
PROVIDER_STATUSES: frozenset[str] = frozenset(
    {"hit", "not_found", "error", "rate_limited", "skipped_quota", "disabled"}
)

DEFAULT_USER_AGENT = "namesur-osint/1.0 (Python-urllib; read-only public metadata)"


@dataclass(frozen=True)
class LeakOptions:
    """Konfiguracja potoku sprawdzania wycieków i infostealerów."""

    providers: frozenset[str] = field(default_factory=lambda: frozenset(ALL_LEAK_PROVIDERS))
    use_hash_leakcheck: bool = True
    deep_limit: int = 20
    timeout: float = 15.0
    use_cache: bool = True
    cache_path: Path | None = None
    result_ttl_seconds: int = 86_400       # 24 h dla wyników per e-mail/nick
    catalog_ttl_seconds: int = 7 * 86_400  # 7 dni dla katalogów HIBP / XposedOrNot
    user_agent: str = DEFAULT_USER_AGENT
    # Domyślne odstępy (sekundy) zgodne z limitami dostawców
    leakcheck_interval: float = 1.1
    xposedornot_interval: float = 1.1
    hudsonrock_interval: float = 0.45
    hibp_interval: float = 0.5
    # Limity rolling-window dla XposedOrNot
    xon_hourly_limit: int = 25
    xon_daily_limit: int = 100
    # Limity per przebieg (profil skanowania) i opcjonalne pojedyncze proxy
    email_limit: int = 10_000
    xon_check_limit: int = 100
    proxy_url: str | None = None
    # Kontekst użytkownika do heurystyki czasowej i korelacji
    birth_years: tuple[int, ...] = ()
    user_keywords: tuple[str, ...] = ()
    user_first_names: tuple[str, ...] = ()
    user_usernames: tuple[str, ...] = ()
    custom_domains: tuple[str, ...] = ()
    has_numbers_input: bool = False


@dataclass
class ProviderOutcome:
    """Wynik zapytania do pojedynczego dostawcy dla jednego kandydata."""

    provider: str
    status: str  # hit | not_found | error | rate_limited | skipped_quota | disabled
    message: str = ""
    from_cache: bool = False
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class BreachIncident:
    """Znormalizowany i zdeduplikowany wpis pojedynczego incydentu wycieku."""

    key: str
    name: str
    title: str = ""
    date: str = ""
    domain: str = ""
    industry: str = ""
    description: str = ""
    data_classes: list[str] = field(default_factory=list)
    records: int | None = None
    verified: bool | None = None
    sensitive: bool | None = None
    password_risk: str = ""
    sources: list[str] = field(default_factory=list)
    catalog_enriched: bool = False


@dataclass
class CandidateAssessment:
    """Końcowa ocena heurystyczna pojedynczego kandydata na adres e-mail."""

    email: str
    local_part: str
    domain: str
    pattern: str
    pattern_score: int
    score: int
    confidence: str  # wysokie | średnie | niskie | brak_sygnałów | nie_sprawdzono
    reasons: list[str] = field(default_factory=list)
    provider_statuses: dict[str, str] = field(default_factory=dict)
    breaches: list[BreachIncident] = field(default_factory=list)
    exposed_field_categories: list[str] = field(default_factory=list)
    infostealer: dict[str, Any] = field(default_factory=dict)
    ghunt_summary: dict[str, Any] | None = None
    xon_risk: dict[str, Any] | None = None
    user_scanner: dict[str, Any] | None = None
    source_username: str | None = None
    pattern_type: str = "generated"
    maigret_hint: dict[str, Any] | None = None
    identity: dict[str, Any] | None = None
    free_apis: dict[str, Any] | None = None
    flags: list[str] = field(default_factory=list)


@dataclass
class LeaksReport:
    """Kompletny raport z przebiegu potoku sprawdzania wycieków."""

    assessments: list[CandidateAssessment] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    aborted: bool = False
    warnings: list[str] = field(default_factory=list)
    maigret: dict[str, Any] | None = None
    identity_summary: dict[str, Any] | None = None
    free_api_results: dict[str, Any] | None = None
