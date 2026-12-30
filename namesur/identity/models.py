"""Modele danych i wagi punktowe dla modułu korelacji tożsamości (`--identity`)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ALL_IDENTITY_PROVIDERS: tuple[str, ...] = (
    "gravatar",
    "openpgp",
    "ubuntu_hkp",
    "gitlab",
    "github",
    "keybase",
)

IDENTITY_USER_AGENT = "namesur-osint/1.0 (Python-urllib; zero-config public metadata)"


@dataclass(frozen=True)
class IdentityScoringWeights:
    """Konfigurowalne wagi punktowe (rozdzielone: istnienie vs korelacja tożsamości)."""

    # Istnienie / aktywność adresu
    openpgp_verified_key: int = 14   # opt-in weryfikacja mailowa w keys.openpgp.org
    gravatar_exists: int = 7         # publiczny profil Gravatar v3
    ubuntu_hkp_active: int = 3       # niezweryfikowane archiwum historyczne HKP
    ubuntu_hkp_weak: int = 1         # klucz z flagą r/d/e (unieważniony/wygasły)

    # Korelacja tożsamości z danymi wejściowymi użytkownika
    gravatar_clue_1: int = 6
    gravatar_clue_2plus: int = 12
    public_email_exact_match: int = 18  # dokładny publiczny e-mail z GitHub/GitLab
    hkp_uid_name_match: int = 4         # zgodność imienia/nazwiska w UID HKP
    profile_nick_match: int = 4         # zgodność samego nicku (GitHub/GitLab/Keybase)
    profile_identity_match: int = 8     # dodatkowo zgodne imię/nazwisko/lokalizacja/proofs
    cross_source_bonus: int = 4         # krzyżowe potwierdzenie tego samego profilu z >=2 źródeł
    fingerprint_match_bonus: int = 4    # zgodny fingerprint PGP między Keybase a VKS/HKP
    temporal_pre_birth_penalty: int = -10
    temporal_too_young_penalty: int = -6


DEFAULT_IDENTITY_WEIGHTS = IdentityScoringWeights()


@dataclass(frozen=True)
class IdentityOptions:
    """Konfiguracja potoku `--identity` (wszystkie wartości działają out-of-the-box)."""

    providers: frozenset[str] = field(default_factory=lambda: frozenset(ALL_IDENTITY_PROVIDERS))
    email_limit: int = 25
    gitlab_email_limit: int = 8
    timeout: float = 10.0
    github_events: bool = False
    use_cache: bool = True
    cache_path: Path | None = None
    profile_ttl_seconds: int = 7 * 86_400  # 7 dni dla profili/kluczy
    user_agent: str = IDENTITY_USER_AGENT
    # Minimalne odstępy (sekundy)
    gravatar_interval: float = 0.6
    openpgp_interval: float = 0.9
    ubuntu_hkp_interval: float = 1.0
    gitlab_interval: float = 0.8
    github_interval: float = 0.6
    github_search_interval: float = 6.2  # max ~10 req/min
    keybase_interval: float = 0.9
    # Budżety rolling-window (bez klucza API)
    gravatar_hourly_limit: int = 100
    gitlab_hourly_limit: int = 60
    github_core_hourly_limit: int = 60
    github_search_minute_limit: int = 10
    proxy_url: str | None = None
    # Kontekst użytkownika
    first_names: tuple[str, ...] = ()
    last_names: tuple[str, ...] = ()
    usernames: tuple[str, ...] = ()
    keywords: tuple[str, ...] = ()
    birth_years: tuple[int, ...] = ()
    custom_domains: tuple[str, ...] = ()


@dataclass
class IdentityProviderResult:
    """Wynik zapytania do pojedynczego dostawcy tożsamości."""

    provider: str
    status: str  # hit | not_found | error | rate_limited | skipped_quota | disabled
    data: dict[str, Any] = field(default_factory=dict)
    message: str = ""
    from_cache: bool = False


@dataclass
class IdentityReport:
    """Zbiorczy raport etapu `--identity`."""

    per_email: dict[str, dict[str, IdentityProviderResult]] = field(default_factory=dict)
    github_profiles: list[dict[str, Any]] = field(default_factory=list)
    gitlab_profiles: list[dict[str, Any]] = field(default_factory=list)
    keybase_profiles: list[dict[str, Any]] = field(default_factory=list)
    discovered_pivots: list[dict[str, Any]] = field(default_factory=list)
    budgets: dict[str, dict[str, int]] = field(default_factory=dict)
    provider_statuses: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    aborted: bool = False
    selected_count: int = 0

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "selected_email_count": self.selected_count,
            "provider_statuses": dict(self.provider_statuses),
            "budgets": dict(self.budgets),
            "github_profiles": list(self.github_profiles),
            "gitlab_profiles": list(self.gitlab_profiles),
            "keybase_profiles": list(self.keybase_profiles),
            "discovered_pivots": list(self.discovered_pivots),
            "warnings": list(self.warnings),
            "aborted": self.aborted,
        }
