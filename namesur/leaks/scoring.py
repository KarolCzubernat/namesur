"""Deterministyczny, wyjaśnialny silnik typowania i scoringu kandydatów."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from namesur.leaks.models import (
    BreachIncident,
    CandidateAssessment,
    ProviderOutcome,
)
from namesur.leaks.providers import is_public_email_domain
from namesur.models import EmailResult
from namesur.normalize import is_common_username

_YEAR_RE = re.compile(r"\b(19\d{2}|20\d{2})\b")

# Kategorie pól profilowych (wyłącznie nazwy kategorii — nigdy wartości!)
PROFILE_FIELD_KEYWORDS: tuple[str, ...] = (
    "first_name",
    "last_name",
    "firstname",
    "lastname",
    "full_name",
    "name",
    "names",
    "username",
    "usernames",
    "phone",
    "phone_number",
    "phone_numbers",
    "address",
    "addresses",
    "physical_addresses",
    "dob",
    "birth_date",
    "date_of_birth",
    "dates of birth",
    "geographic locations",
)

GENERIC_PATTERNS: frozenset[str] = frozenset(
    {
        "first.last",
        "firstlast",
        "f.last",
        "flast",
        "last.first",
        "lastfirst",
        "first_last",
        "first-last",
        "first.l",
        "first",
        "last",
    }
)


@dataclass(frozen=True)
class ScoringWeights:
    """Konfigurowalne wagi punktowe rankingu heurystycznego (skala końcowa 0–100)."""

    pattern_max: float = 25.0
    ghunt_exists: int = 25
    ghunt_rich_profile: int = 5
    ghunt_not_found_penalty: int = -15
    leak_single_source: int = 28
    leak_multi_source_bonus: int = 12
    leak_extra_incident: int = 3
    leak_extra_incident_cap: int = 12
    leak_time_span_bonus: int = 6
    hudsonrock_email_hit: int = 20
    hudsonrock_username_hit: int = 8
    hudsonrock_domain_hit: int = 4
    profile_field_per_category: int = 4
    profile_field_cap: int = 8
    temporal_pre_birth_penalty: int = -10
    temporal_too_young_penalty: int = -6
    collision_warning_penalty: int = -8


DEFAULT_WEIGHTS = ScoringWeights()


def extract_years(dates: list[str]) -> list[int]:
    """Wyciąga unikalne lata (YYYY) z listy dat wycieków."""
    years: set[int] = set()
    for raw in dates:
        if not raw:
            continue
        for match in _YEAR_RE.findall(raw):
            years.add(int(match))
    return sorted(years)


def detect_profile_categories(categories: list[str]) -> list[str]:
    """Wykrywa kategorie pól profilowych w metadanych wycieków."""
    matched: list[str] = []
    seen: set[str] = set()
    for cat in categories:
        lowered = cat.strip().lower()
        if not lowered or lowered in seen:
            continue
        if any(kw in lowered for kw in PROFILE_FIELD_KEYWORDS):
            seen.add(lowered)
            matched.append(cat.strip())
    return matched


def _compute_preliminary_score(
    email: EmailResult,
    leakcheck: ProviderOutcome,
    hudsonrock_email: ProviderOutcome,
    ghunt_entry: dict[str, Any] | None,
    weights: ScoringWeights = DEFAULT_WEIGHTS,
) -> int:
    """Wstępna punktacja po etapie 1 do wyboru kolejności zapytań XposedOrNot."""
    score = round((email.score / 100.0) * weights.pattern_max)
    if leakcheck.status == "hit":
        score += weights.leak_single_source
    if hudsonrock_email.status == "hit":
        score += weights.hudsonrock_email_hit
    if ghunt_entry is not None:
        if ghunt_entry.get("exists"):
            score += weights.ghunt_exists
        elif ghunt_entry.get("status") == "NOT_FOUND":
            score += weights.ghunt_not_found_penalty
    return score


def score_candidate(
    email: EmailResult,
    provider_outcomes: dict[str, ProviderOutcome],
    breaches: list[BreachIncident],
    exposed_categories: list[str],
    infostealer_summary: dict[str, Any],
    ghunt_entry: dict[str, Any] | None = None,
    birth_years: tuple[int, ...] = (),
    has_user_keyword: bool = False,
    weights: ScoringWeights = DEFAULT_WEIGHTS,
) -> CandidateAssessment:
    """Oblicza końcową ocenę heurystyczną (0–100) wraz z czytelnymi powodami."""
    reasons: list[str] = []
    flags: list[str] = []

    # 1. Jakość wzorca wejściowego
    pattern_pts = round((email.score / 100.0) * weights.pattern_max)
    score = pattern_pts
    if email.pattern_type == "username_direct" and email.source_username:
        reasons.append(
            f"Wzorzec 'username_direct' z -u '{email.source_username}' (bazowo +{pattern_pts} pkt)"
        )
        if is_common_username(email.source_username):
            flags.append("pospolity_username")
            reasons.append(
                f"Ostrzeżenie (pospolity_username): krótki lub popularny nick '{email.source_username}' "
                "— podwyższone ryzyko zbieżności z inną osobą"
            )
    else:
        reasons.append(f"Wzorzec '{email.pattern}' (bazowo +{pattern_pts} pkt)")

    # 2. Potwierdzenie GHunt (jeśli aktywne)
    ghunt_summary: dict[str, Any] | None = None
    ghunt_confirmed = False
    if ghunt_entry is not None:
        status = ghunt_entry.get("status") or ("EXISTS" if ghunt_entry.get("exists") else "NOT_FOUND")
        profile = ghunt_entry.get("profile") or {}
        ghunt_summary = {
            "status": status,
            "exists": bool(ghunt_entry.get("exists", False)),
            "gaia_id": profile.get("gaia_id"),
            "last_edit": profile.get("last_edit"),
            "services": list(ghunt_entry.get("services") or []),
            "calendar_public": bool(ghunt_entry.get("calendar_public", False)),
        }
        if status == "EXISTS":
            ghunt_confirmed = True
            score += weights.ghunt_exists
            reasons.append(f"GHunt: potwierdzone istniejące konto Google (+{weights.ghunt_exists} pkt)")
            if ghunt_summary["services"] or ghunt_summary["last_edit"]:
                score += weights.ghunt_rich_profile
                reasons.append(
                    f"GHunt: widoczna aktywność/usługi konta (+{weights.ghunt_rich_profile} pkt)"
                )
        elif status == "NOT_FOUND":
            score += weights.ghunt_not_found_penalty
            reasons.append(f"GHunt: brak konta Google ({weights.ghunt_not_found_penalty} pkt)")
        else:
            reasons.append("GHunt: błąd sprawdzania (nie wpływa na ocenę)")

    # 3. Obecność w wyciekach (niezależne źródła: leakcheck, xposedornot)
    leak_sources_hit: list[str] = []
    for pname in ("leakcheck", "xposedornot"):
        outcome = provider_outcomes.get(pname)
        if outcome and outcome.status == "hit":
            leak_sources_hit.append(pname)

    if leak_sources_hit:
        score += weights.leak_single_source
        reasons.append(
            f"Obecność w bazach wycieków: {', '.join(leak_sources_hit)} (+{weights.leak_single_source} pkt)"
        )
        if len(leak_sources_hit) >= 2:
            score += weights.leak_multi_source_bonus
            reasons.append(
                f"Niezależne potwierdzenie w {len(leak_sources_hit)} źródłach (+{weights.leak_multi_source_bonus} pkt)"
            )

        extra_count = max(0, len(breaches) - 1)
        if extra_count > 0:
            extra_pts = min(weights.leak_extra_incident_cap, extra_count * weights.leak_extra_incident)
            score += extra_pts
            reasons.append(f"Liczba odrębnych incydentów: {len(breaches)} (+{extra_pts} pkt)")

    # Rozpiętość czasowa wycieków
    breach_years = extract_years([b.date for b in breaches])
    if len(breach_years) >= 2:
        span = breach_years[-1] - breach_years[0]
        if span >= 2:
            score += weights.leak_time_span_bonus
            reasons.append(
                f"Aktywność rozciągnięta w czasie: {breach_years[0]}–{breach_years[-1]} (+{weights.leak_time_span_bonus} pkt)"
            )

    # 4. Sygnały infostealer (Hudson Rock Cavalier v2)
    email_stealer_hit = bool(infostealer_summary.get("email_hit"))
    username_hits = list(infostealer_summary.get("matched_usernames") or [])
    domain_hit = bool(infostealer_summary.get("domain_hit"))

    if email_stealer_hit:
        score += weights.hudsonrock_email_hit
        reasons.append(
            f"Hudson Rock: ekspozycja infostealer powiązana z e-mailem (+{weights.hudsonrock_email_hit} pkt)"
        )
    if username_hits:
        score += weights.hudsonrock_username_hit
        reasons.append(
            f"Hudson Rock: korelacja nicku ({', '.join(username_hits[:2])}) (+{weights.hudsonrock_username_hit} pkt)"
        )
    if domain_hit:
        score += weights.hudsonrock_domain_hit
        reasons.append(
            f"Hudson Rock: ekspozycja na własnej domenie {email.domain} (+{weights.hudsonrock_domain_hit} pkt)"
        )

    # 5. Kategorie ujawnionych pól (wyłącznie nazwy kategorii — nie wartości!)
    profile_cats = detect_profile_categories(exposed_categories)
    if profile_cats:
        cat_pts = min(weights.profile_field_cap, len(profile_cats) * weights.profile_field_per_category)
        score += cat_pts
        reasons.append(
            f"Metadane kategorii pól profilowych ({', '.join(profile_cats[:4])}; nie wartości) (+{cat_pts} pkt)"
        )

    # 6. Test logiczny: spójność czasowa z rocznikiem podanym przez użytkownika
    if birth_years and breach_years:
        min_birth = min(birth_years)
        pre_birth = [y for y in breach_years if y < min_birth]
        too_young = [y for y in breach_years if min_birth <= y < min_birth + 10]
        if pre_birth:
            flags.append("anomalia_czasowa")
            score += weights.temporal_pre_birth_penalty
            reasons.append(
                f"Anomalia czasowa: wyciek z roku {pre_birth[0]} wcześniejszy niż podany rocznik {min_birth} "
                f"— możliwy inny właściciel ({weights.temporal_pre_birth_penalty} pkt)"
            )
        elif too_young:
            flags.append("anomalia_czasowa")
            score += weights.temporal_too_young_penalty
            reasons.append(
                f"Uwaga czasowa: wyciek z roku {too_young[0]} przy roczniku {min_birth} "
                f"(bardzo młody wiek) — zweryfikuj możliwość innego właściciela ({weights.temporal_too_young_penalty} pkt)"
            )

    # 7. Ostrzeżenie o kolizji popularnego nazwiska / ogólnego wzorca
    has_digits = any(ch.isdigit() for ch in email.local_part)
    has_anchor = (
        has_digits
        or has_user_keyword
        or bool(username_hits)
        or not is_public_email_domain(email.domain)
        or ghunt_confirmed
    )
    if email.pattern in GENERIC_PATTERNS and not has_anchor and leak_sources_hit:
        flags.append("kolizja_nazwiska")
        score += weights.collision_warning_penalty
        reasons.append(
            "Ostrzeżenie (kolizja_nazwiska): bardzo ogólny wzorzec w publicznej domenie bez dodatkowych "
            f"sygnałów łączących — wycieki mogą należeć do innej osoby ({weights.collision_warning_penalty} pkt)"
        )

    final_score = max(0, min(100, int(round(score))))

    # Statusy per dostawca
    provider_statuses = {name: outcome.status for name, outcome in provider_outcomes.items()}
    if ghunt_entry is not None:
        raw_g = str(ghunt_entry.get("status") or "")
        provider_statuses["ghunt"] = (
            "hit" if raw_g == "EXISTS" else "not_found" if raw_g == "NOT_FOUND" else "error"
        )

    # Etykieta pewności heurystyki
    checked_ok = any(
        outcome.status in {"hit", "not_found"} for outcome in provider_outcomes.values()
    ) or (ghunt_entry is not None and ghunt_entry.get("status") in {"EXISTS", "NOT_FOUND"})
    has_any_signal = bool(leak_sources_hit or email_stealer_hit or ghunt_confirmed or username_hits)

    if not checked_ok:
        confidence = "nie_sprawdzono"
    elif has_any_signal and final_score >= 70:
        confidence = "wysokie"
    elif has_any_signal and final_score >= 45:
        confidence = "średnie"
    elif has_any_signal:
        confidence = "niskie"
    else:
        confidence = "brak_sygnałów"

    xon_risk: dict[str, Any] | None = None
    xon_analytics = provider_outcomes.get("xposedornot_analytics")
    if xon_analytics and isinstance(xon_analytics.data.get("risk"), dict):
        xon_risk = xon_analytics.data["risk"]

    return CandidateAssessment(
        email=email.email,
        local_part=email.local_part,
        domain=email.domain,
        pattern=email.pattern,
        pattern_score=email.score,
        score=final_score,
        confidence=confidence,
        reasons=reasons,
        provider_statuses=provider_statuses,
        breaches=breaches,
        exposed_field_categories=exposed_categories,
        infostealer=infostealer_summary,
        ghunt_summary=ghunt_summary,
        xon_risk=xon_risk,
        source_username=email.source_username,
        pattern_type=email.pattern_type,
        flags=flags,
    )
