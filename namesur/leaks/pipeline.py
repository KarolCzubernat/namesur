"""Wieloetapowy potok sprawdzania wycieków z optymalizacją pod limity zapytań."""

from __future__ import annotations

import sys
from datetime import datetime
from typing import Any

from namesur.domains import domain_priority
from namesur.leaks.cache import LeaksCache
from namesur.leaks.enricher import CatalogIndex
from namesur.leaks.http_client import RateLimitedHttpClient
from namesur.proxy import build_urllib_opener
from namesur.leaks.models import (
    ALL_LEAK_PROVIDERS,
    CandidateAssessment,
    LeakOptions,
    LeaksReport,
    ProviderOutcome,
)
from namesur.leaks.providers import (
    HIBPCatalogClient,
    HudsonRockClient,
    LeakCheckClient,
    XposedOrNotClient,
    is_public_email_domain,
)
from namesur.leaks.scoring import _compute_preliminary_score, score_candidate
from namesur.models import EmailResult
from namesur.normalize import (
    expand_keyword_tokens,
    expand_name_tokens,
    expand_numbers,
    expand_usernames,
)
from namesur.providers import canonical_local_part

_MAX_USERNAME_LOOKUPS = 5


def parse_providers_arg(raw: str) -> frozenset[str]:
    """Parsuje parametr `--leaks-providers` i waliduje nazwy dostawców."""
    if not raw or not raw.strip():
        return frozenset(ALL_LEAK_PROVIDERS)
    requested = {item.strip().lower() for item in raw.split(",") if item.strip()}
    unknown = requested - set(ALL_LEAK_PROVIDERS)
    if unknown:
        valid = ", ".join(ALL_LEAK_PROVIDERS)
        bad = ", ".join(sorted(unknown))
        raise ValueError(f"Nieznane źródła wycieków: {bad}. Dostępne: {valid}.")
    return frozenset(requested)


def extract_birth_years(raw_numbers: tuple[str, ...]) -> tuple[int, ...]:
    """Wyodrębnia wiarygodne roczniki urodzenia (1920..rok bieżący) z liczb użytkownika."""
    current_year = datetime.now().year
    years: set[int] = set()
    for variant in expand_numbers(raw_numbers, expand_years=True):
        if len(variant.value) == 4 and variant.value.isdigit():
            y = int(variant.value)
            if 1920 <= y <= current_year:
                years.add(y)
    return tuple(sorted(years))


def _deduplicate_canonical(emails: list[EmailResult]) -> tuple[list[EmailResult], int]:
    """Usuwa duplikaty kanoniczne przed wysłaniem jakichkolwiek zapytań sieciowych."""
    seen: set[tuple[str, str]] = set()
    unique: list[EmailResult] = []
    for item in emails:
        canon = canonical_local_part(item.local_part, item.domain, validate_providers=True)
        key = (canon, item.domain.lower())
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique, len(emails) - len(unique)


def _select_username_tokens(options: LeakOptions) -> list[str]:
    """Wybiera unikalne tokeny użytkownika do `search-by-username` (bez duplikatów)."""
    candidates: dict[str, None] = {}
    for uname in expand_usernames(options.user_usernames):
        if len(uname) >= 3:
            candidates.setdefault(uname, None)
    for tok in expand_keyword_tokens(options.user_keywords):
        if len(tok.value) >= 3:
            candidates.setdefault(tok.value, None)
    for tok in expand_name_tokens(options.user_first_names):
        if len(tok.value) >= 3:
            candidates.setdefault(tok.value, None)
    return list(candidates.keys())[:_MAX_USERNAME_LOOKUPS]


def _merge_field_categories(
    leakcheck_fields: list[str],
    breaches_data_classes: list[list[str]],
) -> list[str]:
    seen: dict[str, str] = {}
    for field_name in leakcheck_fields:
        key = field_name.strip().lower()
        if key and key not in seen:
            seen[key] = field_name.strip()
    for cls_list in breaches_data_classes:
        for cls_name in cls_list:
            key = cls_name.strip().lower()
            if key and key not in seen:
                seen[key] = cls_name.strip()
    return list(seen.values())


def run_leak_pipeline(
    emails: list[EmailResult],
    options: LeakOptions,
    ghunt_results: list[dict[str, Any]] | None = None,
    http_client: RateLimitedHttpClient | None = None,
    cache: LeaksCache | None = None,
    progress_stream: Any = None,
) -> LeaksReport:
    """Uruchamia wieloetapowy lejek sprawdzania wycieków i rankingu kandydatów.

    Etapy:
      0. Lokalne cache i katalogi referencyjne (HIBP, XposedOrNot).
      1. Szybki odsiew: LeakCheck (SHA-256[:24]) + Hudson Rock (email, username, domain)
         + wyniki GHunta (jeśli aktywne).
      2. Głębokie metadane: XposedOrNot `/v1/check-email` oraz `/v1/breach-analytics`
         w granicach chronionego budżetu (25/godz., 100/dzień).
      3. Lokalne wzbogacenie katalogowe, deduplikacja incydentów i wyjaśnialny scoring.
    """
    stream = progress_stream if progress_stream is not None else sys.stderr
    warnings: list[str] = []
    aborted = False

    # Deduplikacja kanoniczna przed siecią (np. kropki w Gmailu)
    unique_emails, deduped_count = _deduplicate_canonical(emails)

    # Mapa wyników GHunta po znormalizowanym adresie / kluczu kanonicznym
    ghunt_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in ghunt_results or []:
        raw_email = str(entry.get("email") or "").strip().lower()
        if "@" not in raw_email:
            continue
        local, domain = raw_email.split("@", 1)
        canon = canonical_local_part(local, domain, validate_providers=True)
        ghunt_by_key[(canon, domain)] = entry

    # Sortujemy według priorytetu domen (główne PL/Gmail/Proton/Outlook wyżej niż regionalne)
    unique_emails.sort(key=lambda e: (e.pattern_type != "username_direct", -e.score, domain_priority(e.domain), e.email))

    own_cache = cache is None
    active_cache = cache or LeaksCache(db_path=options.cache_path)
    if active_cache.in_memory_fallback:
        warnings.append("Brak dostępu do zapisu cache SQLite — użyto tymczasowego cache w pamięci.")

    http = http_client or RateLimitedHttpClient(
        user_agent=options.user_agent,
        timeout=options.timeout,
        opener=build_urllib_opener(options.proxy_url),
    )

    enabled = options.providers
    leakcheck_client = LeakCheckClient(http, active_cache, options) if "leakcheck" in enabled else None
    xon_client = XposedOrNotClient(http, active_cache, options) if "xposedornot" in enabled else None
    hr_client = HudsonRockClient(http, active_cache, options) if "hudsonrock" in enabled else None
    hibp_client = HIBPCatalogClient(http, active_cache, options) if "hibp_catalog" in enabled else None

    hibp_catalog: list[dict[str, Any]] = []
    xon_catalog: list[dict[str, Any]] = []
    catalog_statuses: dict[str, str] = {}

    # Struktury zbierające wyniki per indeks kandydata
    per_email_outcomes: dict[str, dict[str, ProviderOutcome]] = {
        e.email: {} for e in unique_emails
    }
    username_outcomes: dict[str, ProviderOutcome] = {}
    domain_outcomes: dict[str, ProviderOutcome] = {}

    try:
        # ── Etap 0: Katalogi referencyjne ────────────────────────────────────
        if hibp_client is not None:
            hibp_catalog, hibp_status = hibp_client.fetch_catalog()
            catalog_statuses["hibp_catalog"] = hibp_status
            if hibp_status in {"error", "rate_limited"}:
                warnings.append(f"Nie udało się pobrać katalogu HIBP (status: {hibp_status}).")
        else:
            catalog_statuses["hibp_catalog"] = "disabled"

        if xon_client is not None:
            xon_catalog, xon_cat_status = xon_client.fetch_catalog()
            catalog_statuses["xposedornot_catalog"] = xon_cat_status
            if xon_cat_status in {"error", "rate_limited", "skipped_quota"}:
                warnings.append(f"Katalog XposedOrNot niedostępny (status: {xon_cat_status}).")
        else:
            catalog_statuses["xposedornot_catalog"] = "disabled"

        # ── Etap 1: Szybki odsiew (LeakCheck + Hudson Rock) ──────────────────
        if hr_client is not None:
            for uname in _select_username_tokens(options):
                outcome = hr_client.search_by_username(uname)
                username_outcomes[uname] = outcome
                if outcome.message and "schema_unverified" in outcome.message:
                    warnings.append(f"Hudson Rock (username={uname}): {outcome.message}")

            # search-by-domain wyłącznie dla domen własnych/niemasowych
            non_public_domains = list(
                dict.fromkeys(
                    e.domain.lower()
                    for e in unique_emails
                    if not is_public_email_domain(e.domain)
                )
            )
            for dom in non_public_domains:
                outcome = hr_client.search_by_domain(dom)
                domain_outcomes[dom] = outcome
                if outcome.message and "schema_unverified" in outcome.message:
                    warnings.append(f"Hudson Rock (domain={dom}): {outcome.message}")

        for idx, item in enumerate(unique_emails):
            outcomes = per_email_outcomes[item.email]
            if idx >= max(0, options.email_limit):
                outcomes["leakcheck"] = ProviderOutcome(provider="leakcheck", status="skipped_quota", message="Poza limitem profilu.")
                outcomes["hudsonrock"] = ProviderOutcome(provider="hudsonrock", status="skipped_quota", message="Poza limitem profilu.")
                continue

            if leakcheck_client is not None:
                outcomes["leakcheck"] = leakcheck_client.check_email(item.email)
            else:
                outcomes["leakcheck"] = ProviderOutcome(provider="leakcheck", status="disabled")

            if hr_client is not None:
                hr_outcome = hr_client.search_by_email(item.email)
                outcomes["hudsonrock"] = hr_outcome
                if hr_outcome.message and "schema_unverified" in hr_outcome.message:
                    warnings.append(f"Hudson Rock ({item.email}): {hr_outcome.message}")
            else:
                outcomes["hudsonrock"] = ProviderOutcome(provider="hudsonrock", status="disabled")

        # ── Etap 2: Głębokie metadane (chroniony budżet XposedOrNot) ─────────
        def _ghunt_for(item: EmailResult) -> dict[str, Any] | None:
            canon = canonical_local_part(item.local_part, item.domain, validate_providers=True)
            return ghunt_by_key.get((canon, item.domain.lower()))

        prioritized = sorted(
            unique_emails,
            key=lambda e: (
                -_compute_preliminary_score(
                    e,
                    per_email_outcomes[e.email].get(
                        "leakcheck", ProviderOutcome("leakcheck", "disabled")
                    ),
                    per_email_outcomes[e.email].get(
                        "hudsonrock", ProviderOutcome("hudsonrock", "disabled")
                    ),
                    _ghunt_for(e),
                ),
                e.email,
            ),
        )

        if xon_client is not None:
            deep_used = 0
            xon_used = 0
            for item in prioritized:
                outcomes = per_email_outcomes[item.email]
                if xon_used >= max(0, options.xon_check_limit):
                    outcomes["xposedornot"] = ProviderOutcome(
                        provider="xposedornot",
                        status="skipped_quota",
                        message=f"Osiągnięto limit zapytań profilu ({options.xon_check_limit}).",
                    )
                    continue
                xon_check = xon_client.check_email(item.email)
                outcomes["xposedornot"] = xon_check
                if xon_check.status not in {"skipped_quota", "rate_limited"}:
                    xon_used += 1

                # Głębokie zapytanie breach-analytics tylko dla trafień lub ścisłej czołówki
                lc_hit = outcomes["leakcheck"].status == "hit"
                hr_hit = outcomes["hudsonrock"].status == "hit"
                should_deep = (
                    deep_used < max(0, options.deep_limit)
                    and xon_check.status not in {"skipped_quota", "rate_limited"}
                    and (xon_check.status == "hit" or lc_hit or hr_hit)
                )
                if should_deep:
                    deep_used += 1
                    analytics_outcome = xon_client.fetch_breach_analytics(item.email)
                    outcomes["xposedornot_analytics"] = analytics_outcome
        else:
            for item in prioritized:
                per_email_outcomes[item.email]["xposedornot"] = ProviderOutcome(
                    provider="xposedornot", status="disabled"
                )

        if leakcheck_client and leakcheck_client.halted_reason:
            warnings.append(leakcheck_client.halted_reason)
        if xon_client and xon_client.halted_reason:
            warnings.append(xon_client.halted_reason)
        if hr_client and hr_client.halted_reason:
            warnings.append(hr_client.halted_reason)
        if hibp_client and hibp_client.halted_reason:
            warnings.append(hibp_client.halted_reason)

    except KeyboardInterrupt:
        aborted = True
        warnings.append("Przerwano przez użytkownika (Ctrl+C) — wygenerowano częściowy raport.")
        if stream is not None:
            stream.write("\n[!] Przerwano sprawdzanie wycieków — zapisywanie częściowych wyników...\n")
            stream.flush()

    finally:
        xon_budget = (
            xon_client.get_budget_snapshot()
            if xon_client is not None
            else None
        )
        if own_cache:
            active_cache.close()

    # ── Etap 3: Lokalne wzbogacenie, deduplikacja incydentów i scoring ───────
    catalog_index = CatalogIndex(hibp_catalog=hibp_catalog, xon_catalog=xon_catalog)
    normalized_keywords = [tok.value for tok in expand_keyword_tokens(options.user_keywords)]
    assessments: list[CandidateAssessment] = []

    for item in unique_emails:
        outcomes = per_email_outcomes[item.email]
        lc_outcome = outcomes.get("leakcheck", ProviderOutcome("leakcheck", "disabled"))
        xon_outcome = outcomes.get("xposedornot", ProviderOutcome("xposedornot", "disabled"))
        xon_analytics = outcomes.get("xposedornot_analytics")
        hr_outcome = outcomes.get("hudsonrock", ProviderOutcome("hudsonrock", "disabled"))

        # Dla brakujących źródeł podczas przerwania Ctrl+C oznaczamy status
        if "xposedornot" not in outcomes:
            outcomes["xposedornot"] = ProviderOutcome("xposedornot", "skipped_quota" if aborted else "disabled")

        lc_sources = list(lc_outcome.data.get("sources") or []) if lc_outcome.status == "hit" else []
        lc_fields = list(lc_outcome.data.get("fields") or []) if lc_outcome.status == "hit" else []
        xon_names = list(xon_outcome.data.get("breaches") or []) if xon_outcome.status == "hit" else []
        xon_details = (
            list(xon_analytics.data.get("breaches_details") or [])
            if xon_analytics and xon_analytics.status == "hit"
            else []
        )

        breaches = catalog_index.build_and_merge_incidents(
            leakcheck_sources=lc_sources,
            xon_breach_names=xon_names,
            xon_details=xon_details,
        )
        exposed_categories = _merge_field_categories(
            lc_fields, [b.data_classes for b in breaches]
        )

        # Korelacja z Hudson Rock username/domain
        matched_usernames = [
            uname
            for uname, out in username_outcomes.items()
            if out.status == "hit" and uname in item.local_part.lower()
        ]
        dom_outcome = domain_outcomes.get(item.domain.lower())
        infostealer_summary: dict[str, Any] = {
            "email_hit": hr_outcome.status == "hit",
            "email_status": hr_outcome.status,
            "email_details": hr_outcome.data.get("raw_summary") if hr_outcome.status == "hit" else None,
            "schema_unverified": bool(hr_outcome.data.get("schema_unverified", False)),
            "matched_usernames": matched_usernames,
            "domain_hit": bool(dom_outcome and dom_outcome.status == "hit"),
            "domain_status": dom_outcome.status if dom_outcome else "disabled",
        }

        canon = canonical_local_part(item.local_part, item.domain, validate_providers=True)
        ghunt_entry = ghunt_by_key.get((canon, item.domain.lower()))
        has_user_kw = any(kw in item.local_part.lower() for kw in normalized_keywords if len(kw) >= 3)

        # Zapisujemy status katalogu HIBP przy kandydacie dla przejrzystości
        if "hibp_catalog" in enabled:
            hibp_status = catalog_statuses.get("hibp_catalog", "error")
            if any("hibp_catalog" in b.sources for b in breaches):
                per_email_hibp_status = "hit"
            elif hibp_status in {"ok", "cache"}:
                per_email_hibp_status = "not_found"
            else:
                per_email_hibp_status = hibp_status
            outcomes["hibp_catalog"] = ProviderOutcome(
                provider="hibp_catalog",
                status=per_email_hibp_status,
            )

        # Nie zaśmiecamy słownika statusów wewnętrznym kluczem analityki w eksportowanym widoku
        display_outcomes = {k: v for k, v in outcomes.items()}

        assessment = score_candidate(
            email=item,
            provider_outcomes=display_outcomes,
            breaches=breaches,
            exposed_categories=exposed_categories,
            infostealer_summary=infostealer_summary,
            ghunt_entry=ghunt_entry,
            birth_years=options.birth_years,
            has_user_keyword=has_user_kw,
        )
        assessments.append(assessment)

    assessments.sort(key=lambda a: (-a.score, -len(a.breaches), a.email))

    # Deduplikacja ostrzeżeń przy zachowaniu kolejności
    unique_warnings = list(dict.fromkeys(warnings))

    metadata: dict[str, Any] = {
        "disclaimer": (
            "Ranking stanowi heurystyczne typowanie prawdopodobieństwa oparte na "
            "publicznych metadatach, a nie dowód własności adresu e-mail."
        ),
        "candidates_input": len(emails),
        "candidates_unique": len(unique_emails),
        "duplicates_removed_before_network": deduped_count,
        "enabled_providers": sorted(enabled),
        "leakcheck_hashed": options.use_hash_leakcheck,
        "deep_limit": options.deep_limit,
        "catalogs": {
            "hibp_entries": len(hibp_catalog),
            "hibp_status": catalog_statuses.get("hibp_catalog", "disabled"),
            "xposedornot_entries": len(xon_catalog),
            "xposedornot_status": catalog_statuses.get("xposedornot_catalog", "disabled"),
        },
        "xposedornot_budget": xon_budget,
        "username_lookups": {u: o.status for u, o in username_outcomes.items()},
        "domain_lookups": {d: o.status for d, o in domain_outcomes.items()},
        "aborted": aborted,
    }

    return LeaksReport(
        assessments=assessments,
        metadata=metadata,
        aborted=aborted,
        warnings=unique_warnings,
    )
