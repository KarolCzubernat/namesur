"""Dwutorowy potok korelacji tożsamości (`--identity`), scoring i macierz dowodów."""

from __future__ import annotations

import re
from typing import Any

from namesur.domains import domain_priority
from namesur.identity.cache import IdentityCache
from namesur.identity.http_client import IdentityHttpClient
from namesur.proxy import build_urllib_opener
from namesur.identity.models import (
    ALL_IDENTITY_PROVIDERS,
    DEFAULT_IDENTITY_WEIGHTS,
    IdentityOptions,
    IdentityProviderResult,
    IdentityReport,
    IdentityScoringWeights,
)
from namesur.identity.providers import (
    GitHubClient,
    GitLabClient,
    GravatarClient,
    KeybaseClient,
    OpenPGPVKSClient,
    UbuntuHKPClient,
)
from namesur.leaks.models import CandidateAssessment, LeaksReport
from namesur.leaks.providers import is_public_email_domain
from namesur.leaks.scoring import GENERIC_PATTERNS
from namesur.normalize import (
    expand_keyword_tokens,
    expand_name_tokens,
    expand_usernames,
    is_common_username,
    normalize_text,
)

_YEAR_RE = re.compile(r"\b(19\d{2}|20\d{2})\b")
_TWITTER_URL_RE = re.compile(r"(?:twitter\.com|x\.com)/([A-Za-z0-9_]{1,20})", re.I)
_GITHUB_URL_RE = re.compile(r"github\.com/([A-Za-z0-9-]{1,39})", re.I)


def parse_identity_providers_arg(raw: str) -> frozenset[str]:
    """Parsuje `--identity-providers` i waliduje nazwy źródeł."""
    if not raw or not raw.strip():
        return frozenset(ALL_IDENTITY_PROVIDERS)
    requested = {item.strip().lower() for item in raw.split(",") if item.strip()}
    unknown = requested - set(ALL_IDENTITY_PROVIDERS)
    if unknown:
        valid = ", ".join(ALL_IDENTITY_PROVIDERS)
        raise ValueError(
            f"Nieznane źródła tożsamości: {', '.join(sorted(unknown))}. Dostępne: {valid}."
        )
    return frozenset(requested)


def _extract_context_tokens(options: IdentityOptions) -> tuple[list[str], list[str], list[str], list[str]]:
    firsts = [t.value for t in expand_name_tokens(options.first_names) if len(t.value) >= 3]
    lasts = [t.value for t in expand_name_tokens(options.last_names) if len(t.value) >= 3]
    kws = [t.value for t in expand_keyword_tokens(options.keywords) if len(t.value) >= 3]
    unames = expand_usernames(options.usernames)
    return firsts, lasts, kws, unames


def _match_text_clues(
    text: str,
    firsts: list[str],
    lasts: list[str],
    kws: list[str],
) -> list[str]:
    norm = normalize_text(text)
    if not norm:
        return []
    clues: list[str] = []
    if any(t in norm for t in firsts):
        clues.append("zgodność_imienia")
    if any(t in norm for t in lasts):
        clues.append("zgodność_nazwiska")
    if any(t in norm for t in kws):
        clues.append("zgodność_słowa_kluczowego")
    return clues


def _extract_first_year(raw_date: str) -> int | None:
    if not raw_date:
        return None
    m = _YEAR_RE.search(raw_date)
    return int(m.group(1)) if m else None


def _prioritize_emails(assessments: list[CandidateAssessment], limit: int) -> list[CandidateAssessment]:
    """Wybiera top-N kandydatów: priorytet dla `username_direct`, score oraz głównych domen."""
    ordered = sorted(
        assessments,
        key=lambda a: (
            a.pattern_type != "username_direct",
            -a.score,
            domain_priority(a.domain),
            a.email,
        ),
    )
    if limit <= 0:
        return []
    return ordered[:limit]


def _add_pivot(
    pivots: list[dict[str, Any]],
    seen: set[tuple[str, str]],
    kind: str,
    value: str,
    source: str,
) -> None:
    cleaned = value.strip()
    if not cleaned:
        return
    key = (kind, cleaned.lower())
    if key in seen:
        return
    seen.add(key)
    pivots.append({"type": kind, "value": cleaned, "source": source})


def run_identity_pipeline(
    assessments: list[CandidateAssessment],
    options: IdentityOptions,
    http_client: IdentityHttpClient | None = None,
    cache: IdentityCache | None = None,
) -> IdentityReport:
    """Uruchamia dwutorowy potok korelacji tożsamości (Ścieżka A + Ścieżka B + 1 przeskok)."""
    enabled = options.providers
    own_cache = cache is None
    active_cache = cache or IdentityCache(db_path=options.cache_path)
    http = http_client or IdentityHttpClient(
        user_agent=options.user_agent,
        timeout=options.timeout,
        opener=build_urllib_opener(options.proxy_url),
    )

    grav_client = GravatarClient(http, active_cache, options) if "gravatar" in enabled else None
    vks_client = OpenPGPVKSClient(http, active_cache, options) if "openpgp" in enabled else None
    hkp_client = UbuntuHKPClient(http, active_cache, options) if "ubuntu_hkp" in enabled else None
    gl_client = GitLabClient(http, active_cache, options) if "gitlab" in enabled else None
    gh_client = GitHubClient(http, active_cache, options) if "github" in enabled else None
    kb_client = KeybaseClient(http, active_cache, options) if "keybase" in enabled else None

    selected = _prioritize_emails(assessments, options.email_limit)
    per_email: dict[str, dict[str, IdentityProviderResult]] = {a.email: {} for a in selected}
    github_profiles: list[dict[str, Any]] = []
    gitlab_profiles: list[dict[str, Any]] = []
    keybase_profiles: list[dict[str, Any]] = []
    pivots: list[dict[str, Any]] = []
    seen_pivots: set[tuple[str, str]] = set()
    warnings: list[str] = []
    aborted = False

    firsts, lasts, kws, unames = _extract_context_tokens(options)
    seen_gh_logins: set[str] = set()
    seen_gl_unames: set[str] = set()
    seen_kb_unames: set[str] = set()
    cross_github_handles: list[str] = []
    cross_twitter_handles: list[str] = []

    input_emails_lower = {a.email.lower() for a in assessments}

    try:
        # ── Ścieżka A: zapytania per kandydat e-mail ─────────────────────────
        for idx, candidate in enumerate(selected):
            email = candidate.email
            bucket = per_email[email]

            if grav_client is not None:
                res = grav_client.lookup_email(email)
                bucket["gravatar"] = res
                if res.status == "hit":
                    for acc in res.data.get("verified_accounts") or []:
                        acc_url = str(acc.get("url") or "")
                        if acc_url:
                            _add_pivot(pivots, seen_pivots, "link", acc_url, "gravatar")
                            gh_m = _GITHUB_URL_RE.search(acc_url)
                            if gh_m:
                                cross_github_handles.append(gh_m.group(1))
                            tw_m = _TWITTER_URL_RE.search(acc_url)
                            if tw_m:
                                cross_twitter_handles.append(tw_m.group(1))
                    # W Gmailu kropki zmieniają hash SHA-256 — sprawdzamy także wariant bez kropek
                    if email.lower().endswith("@gmail.com") and "." in candidate.local_part:
                        dotless_email = f"{candidate.local_part.replace('.', '')}@gmail.com"
                        if dotless_email.lower() not in input_emails_lower:
                            alt_res = grav_client.lookup_email(dotless_email)
                            if alt_res.status == "hit" and res.status != "hit":
                                alt_res.data["matched_email_variant"] = dotless_email
                                bucket["gravatar"] = alt_res
            else:
                bucket["gravatar"] = IdentityProviderResult("gravatar", "disabled")

            if vks_client is not None:
                bucket["openpgp"] = vks_client.lookup_email(email)
            else:
                bucket["openpgp"] = IdentityProviderResult("openpgp", "disabled")

            if hkp_client is not None:
                res = hkp_client.lookup_email(email)
                bucket["ubuntu_hkp"] = res
                if res.status == "hit":
                    for key in res.data.get("keys") or []:
                        for uid in key.get("uids") or []:
                            uid_email = str(uid.get("email") or "").strip().lower()
                            if uid_email and uid_email != email.lower():
                                _add_pivot(pivots, seen_pivots, "email", uid_email, "ubuntu_hkp")
            else:
                bucket["ubuntu_hkp"] = IdentityProviderResult("ubuntu_hkp", "disabled")

            # GitLab email search tylko dla wąskiej czołówki (twardy limit 60/godz.)
            if gl_client is not None and idx < max(0, options.gitlab_email_limit):
                res = gl_client.search(email)
                bucket["gitlab"] = res
                if res.status == "hit":
                    for u in res.data.get("users") or []:
                        uname_l = u["username"].lower()
                        if uname_l not in seen_gl_unames:
                            seen_gl_unames.add(uname_l)
                            gitlab_profiles.append(u)
            elif gl_client is None:
                bucket["gitlab"] = IdentityProviderResult("gitlab", "disabled")

        # ── Ścieżka B: zapytania per osoba / nick / domena (raz na token) ────
        # 1. GitHub REST API
        if gh_client is not None:
            for uname in unames:
                res = gh_client.get_user(uname)
                if res.status == "hit" and res.data:
                    login_l = res.data["login"].lower()
                    if login_l not in seen_gh_logins:
                        seen_gh_logins.add(login_l)
                        github_profiles.append(res.data)

            # Maks. 2 precyzyjne zapytania /search/users (ochrona 10 req/min)
            search_queries: list[str] = []
            if firsts and lasts:
                full_q = f"{firsts[0]} {lasts[0]} in:name"
                if kws:
                    search_queries.append(f"{firsts[0]} {lasts[0]} {kws[0]}")
                search_queries.append(full_q)
            elif unames:
                search_queries.append(unames[0])

            for q in search_queries[:2]:
                sres = gh_client.search_users(q, per_page=5)
                if sres.status == "hit":
                    # Dopytaj pełny profil tylko dla top 3 wyników
                    for item in (sres.data.get("items") or [])[:3]:
                        login = str(item.get("login") or "").strip()
                        if not login or login.lower() in seen_gh_logins:
                            continue
                        ures = gh_client.get_user(login)
                        if ures.status == "hit" and ures.data:
                            seen_gh_logins.add(login.lower())
                            github_profiles.append(ures.data)

            # Opcjonalne events/public (--identity-github-events)
            for prof in github_profiles:
                if prof.get("twitter_username"):
                    cross_twitter_handles.append(prof["twitter_username"])
                if prof.get("login"):
                    cross_github_handles.append(prof["login"])
                if prof.get("blog"):
                    _add_pivot(pivots, seen_pivots, "link", prof["blog"], "github")
                if prof.get("email"):
                    em = prof["email"].lower()
                    if em not in input_emails_lower:
                        _add_pivot(pivots, seen_pivots, "email", em, "github")

                if options.github_events and prof.get("login"):
                    ev_res = gh_client.get_public_events_emails(prof["login"])
                    if ev_res.status == "hit":
                        ev_emails = ev_res.data.get("emails") or []
                        prof["event_emails"] = ev_emails
                        for ev_em in ev_emails:
                            addr = str(ev_em.get("email") or "").lower()
                            if addr and addr not in input_emails_lower:
                                _add_pivot(pivots, seen_pivots, "email", addr, "github_events")

        # 2. GitLab username & name search
        if gl_client is not None:
            for uname in unames:
                if uname.lower() in seen_gl_unames:
                    continue
                res = gl_client.lookup_username(uname)
                if res.status == "hit":
                    for u in res.data.get("users") or []:
                        if u["username"].lower() not in seen_gl_unames:
                            seen_gl_unames.add(u["username"].lower())
                            gitlab_profiles.append(u)

            if firsts and lasts:
                res = gl_client.search(f"{firsts[0]} {lasts[0]}")
                if res.status == "hit":
                    for u in res.data.get("users") or []:
                        if u["username"].lower() not in seen_gl_unames:
                            seen_gl_unames.add(u["username"].lower())
                            gitlab_profiles.append(u)

        # 3. Keybase: zbiorczo po usernames + domeny niemasowe
        if kb_client is not None:
            if unames:
                kres = kb_client.lookup_usernames(unames)
                if kres.status == "hit":
                    for u in kres.data.get("users") or []:
                        if u["username"].lower() not in seen_kb_unames:
                            seen_kb_unames.add(u["username"].lower())
                            keybase_profiles.append(u)

            non_public_domains = list(
                dict.fromkeys(
                    d.strip().lower()
                    for d in (list(options.custom_domains) + [a.domain for a in selected])
                    if d.strip() and not is_public_email_domain(d)
                )
            )
            for dom in non_public_domains[:3]:
                dres = kb_client.lookup_domain(dom)
                if dres.status == "hit":
                    for u in dres.data.get("users") or []:
                        if u["username"].lower() not in seen_kb_unames:
                            seen_kb_unames.add(u["username"].lower())
                            keybase_profiles.append(u)

            # 4. Jeden bezpieczny przeskok krzyżowy (1 poziom, bez pętli)
            for gh_login in list(dict.fromkeys(cross_github_handles))[:2]:
                cres = kb_client.lookup_github(gh_login)
                if cres.status == "hit":
                    for u in cres.data.get("users") or []:
                        if u["username"].lower() not in seen_kb_unames:
                            seen_kb_unames.add(u["username"].lower())
                            keybase_profiles.append(u)

            for tw_login in list(dict.fromkeys(cross_twitter_handles))[:2]:
                tres = kb_client.lookup_twitter(tw_login)
                if tres.status == "hit":
                    for u in tres.data.get("users") or []:
                        if u["username"].lower() not in seen_kb_unames:
                            seen_kb_unames.add(u["username"].lower())
                            keybase_profiles.append(u)

            for kp in keybase_profiles:
                for proof in kp.get("proofs") or []:
                    nt = str(proof.get("nametag") or "").strip()
                    pt = str(proof.get("proof_type") or "").strip()
                    if nt and pt in {"github", "twitter", "reddit", "hackernews"}:
                        _add_pivot(pivots, seen_pivots, "username", nt, f"keybase:{pt}")
                    elif nt and pt == "dns" and not is_public_email_domain(nt):
                        _add_pivot(pivots, seen_pivots, "domain", nt, "keybase:dns")

        # Zbierz ostrzeżenia z zatrzymanych providerów
        if grav_client and grav_client.halted_reason:
            warnings.append(grav_client.halted_reason)
        if vks_client and vks_client.halted_reason:
            warnings.append(vks_client.halted_reason)
        if hkp_client and hkp_client.halted_reason:
            warnings.append(hkp_client.halted_reason)
        if gl_client and gl_client.halted_reason:
            warnings.append(gl_client.halted_reason)
        if gh_client and gh_client.core_halted_reason:
            warnings.append(gh_client.core_halted_reason)
        if gh_client and gh_client.search_halted_reason:
            warnings.append(gh_client.search_halted_reason)
        if kb_client and kb_client.halted_reason:
            warnings.append(kb_client.halted_reason)

    except KeyboardInterrupt:
        aborted = True
        warnings.append("Przerwano etap --identity przez użytkownika (Ctrl+C) — zapisano częściowe wyniki.")

    finally:
        budgets = {
            "gravatar": active_cache.get_budget("gravatar", options.gravatar_hourly_limit, 3600.0),
            "gitlab": active_cache.get_budget("gitlab", options.gitlab_hourly_limit, 3600.0),
            "github_core": active_cache.get_budget("github_core", options.github_core_hourly_limit, 3600.0),
            "github_search": active_cache.get_budget("github_search", options.github_search_minute_limit, 60.0),
        }
        if own_cache:
            active_cache.close()

    # Zbiorcze statusy providerów
    provider_statuses: dict[str, str] = {}
    for pname in ALL_IDENTITY_PROVIDERS:
        if pname not in enabled:
            provider_statuses[pname] = "disabled"
            continue
        if pname == "github":
            provider_statuses[pname] = "hit" if github_profiles else (
                "rate_limited" if (gh_client and (gh_client.core_halted_reason or gh_client.search_halted_reason)) else "not_found"
            )
        elif pname == "gitlab":
            provider_statuses[pname] = "hit" if gitlab_profiles else (
                "rate_limited" if (gl_client and gl_client.halted_reason) else "not_found"
            )
        elif pname == "keybase":
            provider_statuses[pname] = "hit" if keybase_profiles else (
                "rate_limited" if (kb_client and kb_client.halted_reason) else "not_found"
            )
        else:
            seen_s = {b[pname].status for b in per_email.values() if pname in b}
            if "hit" in seen_s:
                provider_statuses[pname] = "hit"
            elif "rate_limited" in seen_s:
                provider_statuses[pname] = "rate_limited"
            elif "skipped_quota" in seen_s:
                provider_statuses[pname] = "skipped_quota"
            elif "error" in seen_s:
                provider_statuses[pname] = "error"
            else:
                provider_statuses[pname] = "not_found"

    return IdentityReport(
        per_email=per_email,
        github_profiles=github_profiles,
        gitlab_profiles=gitlab_profiles,
        keybase_profiles=keybase_profiles,
        discovered_pivots=pivots,
        budgets=budgets,
        provider_statuses=provider_statuses,
        warnings=list(dict.fromkeys(warnings)),
        aborted=aborted,
        selected_count=len(selected),
    )


def apply_identity_to_assessments(
    assessments: list[CandidateAssessment],
    id_report: IdentityReport,
    options: IdentityOptions,
    weights: IdentityScoringWeights = DEFAULT_IDENTITY_WEIGHTS,
) -> list[CandidateAssessment]:
    """Łączy sygnały z `--identity` z rankingiem bez podwójnego liczenia dowodów."""
    firsts, lasts, kws, _unames = _extract_context_tokens(options)
    min_birth = min(options.birth_years) if options.birth_years else None

    # Indeks odcisków PGP z Keybase do bezkosztowej korelacji z HKP
    keybase_fingerprints = {
        kp["pgp_fingerprint"].upper()
        for kp in id_report.keybase_profiles
        if kp.get("pgp_fingerprint")
    }

    # Indeks profili po loginie / e-mailu publicznym
    gh_by_login = {p["login"].lower(): p for p in id_report.github_profiles if p.get("login")}
    gl_by_uname = {p["username"].lower(): p for p in id_report.gitlab_profiles if p.get("username")}
    kb_by_uname = {p["username"].lower(): p for p in id_report.keybase_profiles if p.get("username")}

    for assessment in assessments:
        email_lower = assessment.email.lower()
        bucket = id_report.per_email.get(assessment.email, {})
        delta = 0
        matched_clues: list[str] = []
        identity_anchor = False
        # Zestaw już policzonych zewnętrznych profili (brak podwójnego liczenia!)
        counted_profiles: dict[str, set[str]] = {}  # canonical_url_or_key -> set(sources)

        def _note_profile(profile_key: str, source: str) -> None:
            counted_profiles.setdefault(profile_key.lower(), set()).add(source)

        # ── 1. Gravatar v3 ───────────────────────────────────────────────────
        grav_res = bucket.get("gravatar")
        grav_block: dict[str, Any] | None = None
        if grav_res is not None:
            assessment.provider_statuses["gravatar"] = grav_res.status
            if grav_res.status == "hit":
                delta += weights.gravatar_exists
                g_text = " ".join(
                    str(grav_res.data.get(k) or "")
                    for k in ("display_name", "location", "description", "company", "job_title")
                )
                g_clues = _match_text_clues(g_text, firsts, lasts, kws)
                if len(g_clues) >= 2:
                    delta += weights.gravatar_clue_2plus
                    identity_anchor = True
                elif len(g_clues) == 1:
                    delta += weights.gravatar_clue_1
                    identity_anchor = True
                for c in g_clues:
                    if c not in matched_clues:
                        matched_clues.append(c)

                for acc in grav_res.data.get("verified_accounts") or []:
                    gh_m = _GITHUB_URL_RE.search(str(acc.get("url") or ""))
                    if gh_m:
                        _note_profile(f"github:{gh_m.group(1)}", "gravatar")

                assessment.reasons.append(
                    f"Gravatar v3: publiczny profil (+{weights.gravatar_exists} pkt)"
                    + (f", zgodności: {', '.join(g_clues)}" if g_clues else "")
                )
                grav_block = {
                    "status": "hit",
                    "display_name": grav_res.data.get("display_name", ""),
                    "location": grav_res.data.get("location", ""),
                    "profile_url": grav_res.data.get("profile_url", ""),
                    "clues": g_clues,
                }
            else:
                grav_block = {"status": grav_res.status}

        # ── 2. keys.openpgp.org (VKS v1 — zweryfikowany opt-in) ──────────────
        vks_res = bucket.get("openpgp")
        vks_block: dict[str, Any] | None = None
        if vks_res is not None:
            assessment.provider_statuses["openpgp"] = vks_res.status
            if vks_res.status == "hit":
                delta += weights.openpgp_verified_key
                identity_anchor = True
                assessment.reasons.append(
                    f"keys.openpgp.org: zweryfikowany mailowo klucz OpenPGP (+{weights.openpgp_verified_key} pkt)"
                )
                vks_block = {
                    "status": "hit",
                    "verified_key_found": True,
                    "key_length": vks_res.data.get("key_length"),
                    "key_sha256": vks_res.data.get("key_sha256"),
                }
            else:
                vks_block = {"status": vks_res.status, "verified_key_found": False}

        # ── 3. Ubuntu Keyserver (HKP — niezweryfikowane archiwum) ────────────
        hkp_res = bucket.get("ubuntu_hkp")
        hkp_block: dict[str, Any] | None = None
        if hkp_res is not None:
            assessment.provider_statuses["ubuntu_hkp"] = hkp_res.status
            if hkp_res.status == "hit":
                keys = hkp_res.data.get("keys") or []
                active_keys = [
                    k for k in keys if not (k.get("revoked") or k.get("disabled") or k.get("expired"))
                ]
                if active_keys:
                    delta += weights.ubuntu_hkp_active
                    hkp_pts = weights.ubuntu_hkp_active
                else:
                    delta += weights.ubuntu_hkp_weak
                    hkp_pts = weights.ubuntu_hkp_weak

                uid_names = " ".join(
                    uid.get("name", "") for k in keys for uid in (k.get("uids") or [])
                )
                hkp_clues = _match_text_clues(uid_names, firsts, lasts, kws)
                if hkp_clues and active_keys:
                    delta += weights.hkp_uid_name_match
                    hkp_pts += weights.hkp_uid_name_match
                    identity_anchor = True
                    for c in hkp_clues:
                        if c not in matched_clues:
                            matched_clues.append(c)

                # Zgodność odcisku PGP z Keybase
                hkp_fprs = {str(k.get("key_id") or "").upper() for k in keys if k.get("key_id")}
                if hkp_fprs & keybase_fingerprints:
                    delta += weights.fingerprint_match_bonus
                    identity_anchor = True
                    assessment.reasons.append(
                        f"Korelacja PGP: zgodny odcisk klucza między Keybase i Ubuntu HKP (+{weights.fingerprint_match_bonus} pkt)"
                    )

                # Spójność czasowa z rocznikiem urodzenia
                key_years = [y for y in (_extract_first_year(str(k.get("created") or "")) for k in keys) if y]
                if min_birth and key_years:
                    earliest = min(key_years)
                    if earliest < min_birth:
                        if "anomalia_czasowa" not in assessment.flags:
                            assessment.flags.append("anomalia_czasowa")
                        delta += weights.temporal_pre_birth_penalty
                        assessment.reasons.append(
                            f"Anomalia czasowa: klucz PGP z {earliest} r. wcześniejszy niż rocznik {min_birth} "
                            f"({weights.temporal_pre_birth_penalty} pkt)"
                        )
                    elif earliest < min_birth + 10:
                        if "anomalia_czasowa" not in assessment.flags:
                            assessment.flags.append("anomalia_czasowa")
                        delta += weights.temporal_too_young_penalty
                        assessment.reasons.append(
                            f"Uwaga czasowa: klucz PGP z {earliest} r. przy roczniku {min_birth} "
                            f"({weights.temporal_too_young_penalty} pkt)"
                        )

                status_note = "aktywny" if active_keys else "historyczny (r/d/e)"
                assessment.reasons.append(
                    f"Ubuntu HKP (niezweryfikowane, {status_note}): {len(keys)} klucz(y) (+{hkp_pts} pkt)"
                )
                hkp_block = {
                    "status": "hit",
                    "key_count": len(keys),
                    "active_key_count": len(active_keys),
                    "clues": hkp_clues,
                }
            else:
                hkp_block = {"status": hkp_res.status}

        # ── 4. GitHub / GitLab / Keybase korelacja ───────────────────────────
        uname_key = (assessment.source_username or "").lower()

        # GitHub exact public email or username match
        gh_match: dict[str, Any] | None = None
        for prof in id_report.github_profiles:
            ev_emails = {str(e.get("email") or "").lower() for e in (prof.get("event_emails") or [])}
            if prof.get("email", "").lower() == email_lower or email_lower in ev_emails:
                gh_match = {"match_type": "public_email", "login": prof["login"], "url": prof.get("html_url", "")}
                delta += weights.public_email_exact_match
                identity_anchor = True
                _note_profile(f"github:{prof['login']}", "github")
                assessment.reasons.append(
                    f"GitHub: dokładny publiczny e-mail w profilu '{prof['login']}' (+{weights.public_email_exact_match} pkt)"
                )
                break

        if gh_match is None and uname_key and uname_key in gh_by_login:
            prof = gh_by_login[uname_key]
            p_text = " ".join(str(prof.get(k) or "") for k in ("name", "bio", "company", "location"))
            p_clues = _match_text_clues(p_text, firsts, lasts, kws)
            pts = weights.profile_identity_match if p_clues else weights.profile_nick_match
            delta += pts
            if p_clues:
                identity_anchor = True
                for c in p_clues:
                    if c not in matched_clues:
                        matched_clues.append(c)
            _note_profile(f"github:{prof['login']}", "github")
            gh_match = {"match_type": "username", "login": prof["login"], "clues": p_clues, "url": prof.get("html_url", "")}
            assessment.reasons.append(
                f"GitHub: dopasowany nick '{prof['login']}' (+{pts} pkt)"
                + (f" ({', '.join(p_clues)})" if p_clues else "")
            )
            acc_year = _extract_first_year(str(prof.get("created_at") or ""))
            if min_birth and acc_year and acc_year < min_birth:
                if "anomalia_czasowa" not in assessment.flags:
                    assessment.flags.append("anomalia_czasowa")
                delta += weights.temporal_pre_birth_penalty
                assessment.reasons.append(
                    f"Anomalia czasowa: konto GitHub z {acc_year} r. wcześniejsze niż rocznik {min_birth} "
                    f"({weights.temporal_pre_birth_penalty} pkt)"
                )

        if gh_match:
            assessment.provider_statuses["github"] = "hit"
        elif "github" in options.providers:
            assessment.provider_statuses["github"] = id_report.provider_statuses.get("github", "not_found")

        # GitLab match
        gl_match: dict[str, Any] | None = None
        for prof in id_report.gitlab_profiles:
            if prof.get("public_email", "").lower() == email_lower:
                gl_match = {"match_type": "public_email", "username": prof["username"], "url": prof.get("web_url", "")}
                delta += weights.public_email_exact_match
                identity_anchor = True
                _note_profile(f"gitlab:{prof['username']}", "gitlab")
                assessment.reasons.append(
                    f"GitLab: dokładny publiczny e-mail w profilu '{prof['username']}' (+{weights.public_email_exact_match} pkt)"
                )
                break

        if gl_match is None and uname_key and uname_key in gl_by_uname:
            prof = gl_by_uname[uname_key]
            p_clues = _match_text_clues(str(prof.get("name") or ""), firsts, lasts, kws)
            pts = weights.profile_identity_match if p_clues else weights.profile_nick_match
            delta += pts
            if p_clues:
                identity_anchor = True
                for c in p_clues:
                    if c not in matched_clues:
                        matched_clues.append(c)
            _note_profile(f"gitlab:{prof['username']}", "gitlab")
            gl_match = {"match_type": "username", "username": prof["username"], "clues": p_clues, "url": prof.get("web_url", "")}
            assessment.reasons.append(
                f"GitLab: dopasowany nick '{prof['username']}' (+{pts} pkt)"
            )

        if gl_match:
            assessment.provider_statuses["gitlab"] = "hit"
        elif "gitlab" in options.providers and "gitlab" in bucket:
            assessment.provider_statuses["gitlab"] = bucket["gitlab"].status

        # Keybase match (tylko po nicku lub dowodach — brak wyszukiwania po e-mailu)
        kb_match: dict[str, Any] | None = None
        if uname_key and uname_key in kb_by_uname:
            prof = kb_by_uname[uname_key]
            p_text = " ".join(str(prof.get(k) or "") for k in ("full_name", "location", "bio"))
            p_clues = _match_text_clues(p_text, firsts, lasts, kws)
            proofs = prof.get("proofs") or []
            for proof in proofs:
                if proof.get("proof_type") == "github" and proof.get("nametag"):
                    _note_profile(f"github:{proof['nametag']}", "keybase")
            pts = weights.profile_identity_match if (p_clues or proofs) else weights.profile_nick_match
            delta += pts
            if p_clues or proofs:
                identity_anchor = True
            for c in p_clues:
                if c not in matched_clues:
                    matched_clues.append(c)
            kb_match = {
                "username": prof["username"],
                "full_name": prof.get("full_name", ""),
                "location": prof.get("location", ""),
                "proofs_count": len(proofs),
                "clues": p_clues,
            }
            assessment.reasons.append(
                f"Keybase: profil '{prof['username']}' ({len(proofs)} dowodów) (+{pts} pkt)"
            )
            kb_year = _extract_first_year(str(prof.get("created") or ""))
            if min_birth and kb_year and kb_year < min_birth:
                if "anomalia_czasowa" not in assessment.flags:
                    assessment.flags.append("anomalia_czasowa")
                delta += weights.temporal_pre_birth_penalty
                assessment.reasons.append(
                    f"Anomalia czasowa: konto Keybase z {kb_year} r. wcześniejsze niż rocznik {min_birth} "
                    f"({weights.temporal_pre_birth_penalty} pkt)"
                )

        if kb_match:
            assessment.provider_statuses["keybase"] = "hit"
        elif "keybase" in options.providers:
            assessment.provider_statuses["keybase"] = id_report.provider_statuses.get("keybase", "not_found")

        # Bonus za krzyżowe potwierdzenie TEGO SAMEGO profilu (brak podwójnego liczenia!)
        cross_confirmed = [k for k, srcs in counted_profiles.items() if len(srcs) >= 2]
        if cross_confirmed:
            delta += weights.cross_source_bonus
            assessment.reasons.append(
                f"Krzyżowe potwierdzenie profilu ({cross_confirmed[0]}) w >=2 źródłach (+{weights.cross_source_bonus} pkt)"
            )

        # Podtrzymanie kolizji nazwiska dla ogólnych wzorców bez kotwicy tożsamości
        if (
            assessment.pattern in GENERIC_PATTERNS
            and not identity_anchor
            and grav_block
            and grav_block.get("status") == "hit"
            and "kolizja_nazwiska" not in assessment.flags
        ):
            assessment.flags.append("kolizja_nazwiska")
            assessment.reasons.append(
                "Ostrzeżenie (kolizja_nazwiska): profil Gravatar bez dodatkowych cech łączących z tą osobą"
            )

        assessment.score = max(0, min(100, assessment.score + delta))
        if delta > 0 and identity_anchor and assessment.score >= 70:
            assessment.confidence = "wysokie"
        elif delta > 0 and assessment.score >= 45 and assessment.confidence in {"niskie", "brak_sygnałów", "nie_sprawdzono"}:
            assessment.confidence = "średnie"

        assessment.identity = {
            "gravatar": grav_block,
            "openpgp_vks": vks_block,
            "ubuntu_hkp": hkp_block,
            "github_match": gh_match,
            "gitlab_match": gl_match,
            "keybase_match": kb_match,
            "matched_clues": matched_clues,
            "score_delta": delta,
        }

    assessments.sort(key=lambda a: (-a.score, a.email))
    return assessments


def _sym(status: str | None) -> str:
    if status == "hit":
        return "+"
    if status == "not_found":
        return "-"
    if status in {"error", "rate_limited", "skipped_quota"}:
        return "?"
    return "·"


def format_identity_summary(
    id_report: IdentityReport,
    assessments: list[CandidateAssessment],
    top_n: int = 10,
) -> str:
    """Tworzy podsumowanie budżetów, macierz dowodów i listę `discovered_pivots` (EN domyślnie, `--pl` PL)."""
    from namesur.i18n import tr

    b = id_report.budgets
    lines = [f"=== {tr('Identity Correlation Summary (--identity)', 'Podsumowanie korelacji tożsamości (--identity)')} ==="]
    if b:
        lines.append(
            f"{tr('Budgets', 'Budżety')}: Gravatar {b['gravatar']['used']}/{b['gravatar']['limit']}h | "
            f"GitHub Core {b['github_core']['used']}/{b['github_core']['limit']}h | "
            f"GitHub Search {b['github_search']['used']}/{b['github_search']['limit']}min | "
            f"GitLab {b['gitlab']['used']}/{b['gitlab']['limit']}h."
        )
    for warning in id_report.warnings:
        lines.append(f"{tr('Note', 'Uwaga')}: {warning}")

    if assessments:
        lines.append(tr("Evidence matrix (+ hit, - none, ? error/limit, · not checked):", "Macierz dowodów (+ trafienie, - brak, ? błąd/limit, · nie sprawdzono):"))
        lines.append(
            f"  {tr('Email', 'Adres'):<30} {tr('Pts', 'Pkt'):>3}  Grav PGP HKP GH  GL  KB  GHu Lks US  Mgr"
        )
        for item in assessments[:top_n]:
            ps = item.provider_statuses
            leaks_st = (
                "hit"
                if any(ps.get(p) == "hit" for p in ("leakcheck", "xposedornot", "hudsonrock"))
                else ("not_found" if any(ps.get(p) == "not_found" for p in ("leakcheck", "xposedornot")) else None)
            )
            mh = item.maigret_hint or {}
            mgr_st = "hit" if int(mh.get("found_count") or 0) > 0 else ("not_found" if mh.get("status") == "ok" else None)
            lines.append(
                f"  {item.email[:30]:<30} {item.score:>3}  "
                f"  {_sym(ps.get('gravatar'))}   {_sym(ps.get('openpgp'))}   {_sym(ps.get('ubuntu_hkp'))} "
                f"  {_sym(ps.get('github'))}   {_sym(ps.get('gitlab'))}   {_sym(ps.get('keybase'))} "
                f"  {_sym(ps.get('ghunt'))}   {_sym(leaks_st)}   {_sym(ps.get('user_scanner'))}   {_sym(mgr_st)}"
            )

    if id_report.discovered_pivots:
        sample = ", ".join(
            f"{p['type']}:{p['value']} ({p['source']})"
            for p in id_report.discovered_pivots[:8]
        )
        lines.append(f"{tr('Suggested pivots (discovered_pivots)', 'Sugerowane pivoty (discovered_pivots)')}: {sample}")

    return "\n".join(lines)


def merge_identity_into_report(report: LeaksReport, id_report: IdentityReport) -> None:
    """Dołącza sekcję `identity_summary` do wspólnego raportu JSON."""
    report.identity_summary = id_report.to_summary_dict()
    report.metadata["identity"] = {
        "selected_email_count": id_report.selected_count,
        "provider_statuses": dict(id_report.provider_statuses),
        "aborted": id_report.aborted,
    }
    for warning in id_report.warnings:
        if warning not in report.warnings:
            report.warnings.append(warning)
    if id_report.aborted:
        report.aborted = True
