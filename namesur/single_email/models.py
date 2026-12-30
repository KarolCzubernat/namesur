"""Modele danych dla trybu v2 (sprawdzanie jednego konkretnego adresu e-mail)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class SingleEmailOptions:
    """Konfiguracja przebiegu v2 dla jednego adresu e-mail."""

    email: str
    enable_leaks: bool = True
    enable_identity: bool = True
    enable_user_scanner: bool = True
    enable_ghunt: bool = True
    enable_maigret: bool = True
    enable_free_apis: bool = False
    enable_mx_lookup: bool = True
    derive_username: bool = True
    max_pivots: int = 3
    use_hash_leakcheck: bool = True
    use_cache: bool = True
    skip_one_time_credits: bool = False
    scan_profile: str = "medium"
    timeout: float = 15.0
    proxy_url: str | None = None
    keys_file: Path | str | None = None
    user_scanner_cross_scan: bool = True
    user_scanner_delay: float = 0.5
    user_scanner_concurrency: int = 6
    user_scanner_timeout: int = 15
    maigret_top_sites: int = 200
    maigret_timeout: int = 12
    ghunt_delay: float = 2.0
    ghunt_timeout: int = 60
    ghunt_force: bool = False  # True gdy użytkownik jawnie wymusił --check-ghunt
    free_api_providers: str = ""
    context_keywords: tuple[str, ...] = ()  # opcjonalne NIP/REGON/firma dla rejestrów PL


@dataclass
class SingleEmailReport:
    """Pełny, zdeduplikowany raport ekspozycji, rejestracji i śladów jednego e-maila."""

    mode: str = "single_email"
    email: str = ""
    canonical_email: str = ""
    local_part: str = ""
    domain: str = ""
    provider_family: str = ""
    is_public_domain: bool = False
    is_proton_alias: bool = False
    derived_username: str | None = None
    domain_mx: dict[str, Any] = field(default_factory=dict)
    assessment: dict[str, Any] = field(default_factory=dict)
    breach_timeline: list[dict[str, Any]] = field(default_factory=list)
    infostealer_summary: dict[str, Any] = field(default_factory=dict)
    registrations: dict[str, Any] = field(default_factory=dict)
    identity_profiles: dict[str, Any] = field(default_factory=dict)
    dorking_hits: dict[str, Any] = field(default_factory=dict)
    domain_context: dict[str, Any] = field(default_factory=dict)
    maigret_hints: dict[str, Any] = field(default_factory=dict)
    discovered_pivots: list[dict[str, str]] = field(default_factory=list)
    provider_statuses: dict[str, str] = field(default_factory=dict)
    raw_api_data: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    credits_used: dict[str, float] = field(default_factory=dict)
    one_time_credits_used: dict[str, float] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    aborted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
