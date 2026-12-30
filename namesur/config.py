"""Centralna konfiguracja limitów API, profili skanowania i estymator budżetu."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from namesur.domains import domain_priority


@dataclass(frozen=True)
class RateLimitSpec:
    """Specyfikacja bezkluczowego limitu pojedynczego API (per IP)."""

    provider: str
    per_second: float | None = None
    per_minute: int | None = None
    per_hour: int | None = None
    per_day: int | None = None
    min_interval: float = 0.5
    verified_at: str = "2026-12-30"
    verified_official: bool = True
    source_note: str = ""


# Limity zweryfikowane w dokumentacji online dnia 2026-12-30
RATE_LIMITS: dict[str, RateLimitSpec] = {
    "xposedornot": RateLimitSpec(
        provider="xposedornot",
        per_second=2.0,
        per_hour=25,
        per_day=100,
        min_interval=1.1,
        verified_at="2026-12-30",
        verified_official=True,
        source_note="xposedornot.com API docs (ochrona xGuardian, HTTP 429 + Retry-After)",
    ),
    "leakcheck": RateLimitSpec(
        provider="leakcheck",
        per_second=1.0,
        min_interval=1.1,
        verified_at="2026-12-30",
        verified_official=True,
        source_note="LeakCheck Public API (1 req/s, brak opublikowanego twardego limitu dziennego)",
    ),
    "hudsonrock": RateLimitSpec(
        provider="hudsonrock",
        per_second=5.0,
        min_interval=0.45,
        verified_at="2026-12-30",
        verified_official=False,
        source_note="Wartość referencyjna (brak oficjalnego SLA dla v2 osint-tools; ~50 req/10s obserwowane w OSS)",
    ),
    "hibp_catalog": RateLimitSpec(
        provider="hibp_catalog",
        min_interval=0.5,
        verified_at="2026-12-30",
        verified_official=True,
        source_note="Publiczny katalog CC BY 4.0 pobierany raz do cache (wymagany User-Agent)",
    ),
    "gravatar": RateLimitSpec(
        provider="gravatar",
        per_hour=100,
        min_interval=0.6,
        verified_at="2026-12-30",
        verified_official=True,
        source_note="Gravatar REST API v3 Profiles (100 req/godz. bez klucza; awatary bez limitu)",
    ),
    "openpgp": RateLimitSpec(
        provider="openpgp",
        min_interval=0.9,
        verified_at="2026-12-30",
        verified_official=False,
        source_note="Wartość referencyjna (brak sztywnego SLA dla keys.openpgp.org VKS v1)",
    ),
    "ubuntu_hkp": RateLimitSpec(
        provider="ubuntu_hkp",
        min_interval=1.0,
        verified_at="2026-12-30",
        verified_official=False,
        source_note="Wartość referencyjna (brak sztywnego SLA dla keyserver.ubuntu.com HKP)",
    ),
    "gitlab": RateLimitSpec(
        provider="gitlab",
        per_hour=60,
        min_interval=0.8,
        verified_at="2026-12-30",
        verified_official=True,
        source_note="GitLab.com REST API v4 (60 req/godz. per IP bez tokena; GraphQL osobne 240/godz.)",
    ),
    "github_core": RateLimitSpec(
        provider="github_core",
        per_hour=60,
        min_interval=0.6,
        verified_at="2026-12-30",
        verified_official=True,
        source_note="GitHub REST API core (60 req/godz. per IP bez tokena; wymagany User-Agent)",
    ),
    "github_search": RateLimitSpec(
        provider="github_search",
        per_minute=10,
        min_interval=6.2,
        verified_at="2026-12-30",
        verified_official=True,
        source_note="GitHub REST Search API (10 req/min per IP bez tokena; /search/code wymaga auth)",
    ),
    "keybase": RateLimitSpec(
        provider="keybase",
        min_interval=0.9,
        verified_at="2026-12-30",
        verified_official=False,
        source_note="Wartość referencyjna (brak twardego SLA w dokumentacji Keybase 1.0)",
    ),
}


@dataclass(frozen=True)
class ScanProfileSpec:
    """Profil szerokości/głębokości skanu dopasowany do limitów bezkluczowych API."""

    name: str
    description: str
    default_depth: str
    local_limit: int
    leaks_email_limit: int
    xon_check_limit: int
    xon_deep_limit: int
    identity_email_limit: int
    gitlab_email_limit: int
    user_scanner_limit: int
    user_scanner_cross_scan: bool
    maigret_top_sites: int


SCAN_PROFILES: dict[str, ScanProfileSpec] = {
    "low": ScanProfileSpec(
        name="low",
        description="Szybki, bezpieczny rekonesans — duży zapas w darmowych limitach.",
        default_depth="basic",
        local_limit=100,
        leaks_email_limit=15,
        xon_check_limit=10,
        xon_deep_limit=3,
        identity_email_limit=10,
        gitlab_email_limit=5,
        user_scanner_limit=5,
        user_scanner_cross_scan=False,
        maigret_top_sites=100,
    ),
    "medium": ScanProfileSpec(
        name="medium",
        description="Zrównoważony lejek (~50–70% bezpiecznego budżetu godzinowego).",
        default_depth="standard",
        local_limit=500,
        leaks_email_limit=50,
        xon_check_limit=18,
        xon_deep_limit=8,
        identity_email_limit=25,
        gitlab_email_limit=8,
        user_scanner_limit=15,
        user_scanner_cross_scan=False,
        maigret_top_sites=150,
    ),
    "high": ScanProfileSpec(
        name="high",
        description="Szeroki skan z priorytetyzacją i lokalną kolejką (może przekroczyć 1h budżetu).",
        default_depth="deep",
        local_limit=2500,
        leaks_email_limit=180,
        xon_check_limit=25,
        xon_deep_limit=15,
        identity_email_limit=80,
        gitlab_email_limit=20,
        user_scanner_limit=30,
        user_scanner_cross_scan=False,
        maigret_top_sites=300,
    ),
    "max": ScanProfileSpec(
        name="max",
        description="Pełny zakres z twardym rate limiterem i wsparciem wznawiania sesji.",
        default_depth="deep",
        local_limit=10000,
        leaks_email_limit=10000,
        xon_check_limit=100,
        xon_deep_limit=25,
        identity_email_limit=200,
        gitlab_email_limit=60,
        user_scanner_limit=50,
        user_scanner_cross_scan=True,
        maigret_top_sites=500,
    ),
}


def estimate_scan_plan(
    profile: ScanProfileSpec,
    unique_email_count: int,
    domains: list[str],
    *,
    enable_ghunt: bool,
    enable_leaks: bool,
    enable_identity: bool,
    enable_user_scanner: bool,
    enable_maigret: bool,
    usernames_count: int,
    leaks_deep_limit: int,
    identity_email_limit: int,
    user_scanner_limit: int,
    maigret_top_sites: int,
    xon_remaining_hour: int = 25,
    xon_remaining_day: int = 100,
    gravatar_remaining_hour: int = 100,
    gitlab_remaining_hour: int = 60,
    github_remaining_hour: int = 60,
) -> dict[str, Any]:
    """Oblicza plan zapytań, estymację czasu oraz dopasowanie do pozostałego budżetu."""
    calls: dict[str, int] = {}
    est_seconds = 0.0
    warnings: list[str] = []

    if enable_ghunt:
        calls["ghunt"] = unique_email_count
        est_seconds += unique_email_count * 3.0

    if enable_leaks:
        leaks_n = min(unique_email_count, profile.leaks_email_limit)
        xon_n = min(leaks_n, profile.xon_check_limit)
        calls["leakcheck"] = leaks_n
        calls["hudsonrock"] = leaks_n
        calls["xposedornot_check"] = xon_n
        calls["xposedornot_analytics_max"] = min(xon_n, leaks_deep_limit)
        est_seconds += (
            leaks_n * RATE_LIMITS["leakcheck"].min_interval
            + leaks_n * RATE_LIMITS["hudsonrock"].min_interval
            + xon_n * RATE_LIMITS["xposedornot"].min_interval
        )
        if xon_n > xon_remaining_hour:
            warnings.append(
                f"XposedOrNot: planowane {xon_n} zapytań przekracza pozostały budżet godzinowy "
                f"({xon_remaining_hour}/25) — nadwyżka otrzyma status skipped_quota."
            )
        if unique_email_count > xon_remaining_day and xon_remaining_day >= 0:
            days_needed = max(1, (unique_email_count + 99) // 100)
            if days_needed > 1 and profile.name in {"high", "max"}:
                warnings.append(
                    f"XposedOrNot: dla {unique_email_count} kandydatów potrzeba ok. {days_needed} dni "
                    "bez klucza API (limit 100/dzień). Użyj mniejszego limitu lub wznawiaj z cache."
                )

    if enable_identity:
        id_n = min(unique_email_count, identity_email_limit)
        gl_n = min(id_n, profile.gitlab_email_limit)
        calls["gravatar"] = id_n
        calls["openpgp"] = id_n
        calls["ubuntu_hkp"] = id_n
        calls["gitlab"] = gl_n
        calls["github_core"] = min(6, usernames_count + 3)
        calls["github_search"] = 2
        est_seconds += (
            id_n * (RATE_LIMITS["gravatar"].min_interval + RATE_LIMITS["openpgp"].min_interval + RATE_LIMITS["ubuntu_hkp"].min_interval)
            + gl_n * RATE_LIMITS["gitlab"].min_interval
            + 2 * RATE_LIMITS["github_search"].min_interval
        )
        if id_n > gravatar_remaining_hour:
            warnings.append(
                f"Gravatar: planowane {id_n} zapytań przekracza pozostały budżet godzinowy ({gravatar_remaining_hour}/100)."
            )
        if gl_n > gitlab_remaining_hour:
            warnings.append(
                f"GitLab: planowane {gl_n} zapytań przekracza pozostały budżet godzinowy ({gitlab_remaining_hour}/60)."
            )
        if calls["github_core"] > github_remaining_hour:
            warnings.append(
                f"GitHub Core: pozostało {github_remaining_hour}/60 zapytań w tej godzinie."
            )

    if enable_user_scanner:
        us_n = min(unique_email_count, user_scanner_limit)
        calls["user_scanner_emails"] = us_n
        est_seconds += us_n * 22.0

    if enable_maigret and usernames_count > 0:
        calls["maigret_usernames"] = usernames_count
        est_seconds += usernames_count * (maigret_top_sites * 0.12)

    low_priority_domains = [d for d in domains if domain_priority(d) >= 3]
    if low_priority_domains and profile.name in {"low", "medium"}:
        warnings.append(
            f"Wykryto {len(low_priority_domains)} rzadszych/regionalnych domen — trafią na koniec kolejki "
            f"i przy profilu '{profile.name}' mogą nie zmieścić się w limicie."
        )

    return {
        "profile": profile.name,
        "unique_emails": unique_email_count,
        "domain_count": len(domains),
        "estimated_calls": calls,
        "estimated_seconds": int(round(est_seconds)),
        "warnings": warnings,
    }


def format_scan_plan(plan: dict[str, Any]) -> str:
    """Formatuje czytelny plan skanu i estymację budżetu po polsku."""
    secs = int(plan.get("estimated_seconds") or 0)
    if secs >= 60:
        mins, rem = divmod(secs, 60)
        time_str = f"~{mins} min {rem} s"
    else:
        time_str = f"~{secs} s"

    lines = [
        f"=== Plan skanu (profil: {plan['profile']}) ===",
        f"Kandydaci (po deduplikacji kanonicznej): {plan['unique_emails']} | Domeny: {plan['domain_count']} | Szac. czas: {time_str}",
    ]
    calls = plan.get("estimated_calls") or {}
    if calls:
        parts = [f"{k}={v}" for k, v in calls.items()]
        lines.append(f"Planowane zapytania: {', '.join(parts)}")
    else:
        lines.append("Planowane zapytania sieciowe: 0 (tryb offline).")
    for w in plan.get("warnings") or []:
        lines.append(f"Uwaga: {w}")
    return "\n".join(lines)
