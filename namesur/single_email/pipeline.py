"""5-etapowy potok trybu v2 (`--email`) — maksymalna ilość metadanych bez haseł."""

from __future__ import annotations

import re
import threading
from datetime import datetime, timezone
from typing import Any, Callable

from namesur.free_apis.cache import FreeApiCache
from namesur.free_apis.http_client import FreeApiHttpClient
from namesur.free_apis.keys import KeyStore, load_api_keys
from namesur.free_apis.pipeline import parse_free_api_providers_arg
from namesur.free_apis.providers_b2b import (
    AbstractEmailClient,
    ApolloClient,
    BouncerClient,
    EmailRepClient,
    HunterClient,
    LushaClient,
    MailboxlayerClient,
    PDLClient,
    RocketReachClient,
    SnovClient,
    TombaClient,
    ZeroBounceClient,
)
from namesur.free_apis.providers_core_serp import (
    GitHubPatClient,
    GitLabPatClient,
    GravatarKeyClient,
    SerpApiClient,
    SerperClient,
    StackExchangeClient,
    TavilyClient,
)
from namesur.free_apis.providers_infra import (
    CeidgClient,
    GusRegonClient,
    SecurityTrailsClient,
    ShodanClient,
    URLScanClient,
    VirusTotalClient,
    WhoisFreaksClient,
    WhoisXMLClient,
)
from namesur.free_apis.providers_leaks import (
    BreachDirectoryClient,
    EnzoicClient,
    HudsonRockV3Client,
    IntelXClient,
    LeakLookupClient,
    RansomwareLiveClient,
)
from namesur.free_apis.registry import API_REGISTRY
from namesur.i18n import tr, translate_status_value
from namesur.identity.pipeline import (
    IdentityOptions,
    run_identity_pipeline,
)
from namesur.identity.providers import GravatarClient
from namesur.identity.cache import IdentityCache
from namesur.identity.http_client import IdentityHttpClient
from namesur.leaks.models import CandidateAssessment, LeakOptions
from namesur.leaks.pipeline import run_leak_pipeline
from namesur.models import EmailResult
from namesur.proxy import build_urllib_opener
from namesur.single_email.analysis import (
    analyze_email_address,
    derive_username_from_email,
    extract_rich_artifacts,
    lookup_domain_mx,
    strip_sensitive_recursive,
)
from namesur.single_email.models import SingleEmailOptions, SingleEmailReport

_BREACH_KEY_RE = re.compile(r"[^a-z0-9]+")
_NIP_RE = re.compile(r"\b\d{10}\b")
_REGON_RE = re.compile(r"\b(?:\d{9}|\d{14})\b")

EmitFn = Callable[[str, int, str, str], None]


def _noop_emit(_stage: str, _progress: int, _level: str, _message: str) -> None:
    return


def _norm_breach_key(name: str) -> str:
    return _BREACH_KEY_RE.sub("", name.strip().lower())


def _merge_breach(
    bucket: dict[str, dict[str, Any]],
    *,
    name: str,
    title: str = "",
    date: str = "",
    domain: str = "",
    industry: str = "",
    description: str = "",
    data_classes: list[str] | None = None,
    records: int | None = None,
    verified: bool | None = None,
    sources: list[str] | None = None,
) -> None:
    key = _norm_breach_key(name or title)
    if not key:
        return
    entry = bucket.get(key)
    if entry is None:
        bucket[key] = {
            "key": key,
            "name": name or title,
            "title": title or name,
            "date": date or "",
            "domain": domain or "",
            "industry": industry or "",
            "description": (description or "")[:500],
            "data_classes": list(dict.fromkeys(data_classes or [])),
            "records": records,
            "verified": verified,
            "sources": list(dict.fromkeys(sources or [])),
        }
        return
    if title and len(title) > len(entry["title"]):
        entry["title"] = title
    if date and (not entry["date"] or len(date) > len(entry["date"])):
        entry["date"] = date
    if domain and not entry["domain"]:
        entry["domain"] = domain
    if industry and not entry["industry"]:
        entry["industry"] = industry
    if description and len(description) > len(entry["description"]):
        entry["description"] = description[:500]
    if records and not entry["records"]:
        entry["records"] = records
    if verified is not None and entry["verified"] is None:
        entry["verified"] = verified
    for dc in data_classes or []:
        if dc and dc not in entry["data_classes"]:
            entry["data_classes"].append(dc)
    for src in sources or []:
        if src and src not in entry["sources"]:
            entry["sources"].append(src)


def _add_pivot(
    pivots: list[dict[str, str]],
    seen: set[tuple[str, str]],
    kind: str,
    value: str,
    source: str,
) -> None:
    cleaned = str(value or "").strip()
    if not cleaned:
        return
    key = (kind, cleaned.lower())
    if key in seen:
        return
    seen.add(key)
    pivots.append({"type": kind, "value": cleaned, "source": source})


def build_single_email_plan(options: SingleEmailOptions) -> dict[str, Any]:
    """Buduje plan zapytań `--dry-run` dla trybu v2 (zero zapytań do API wycieków/profili)."""
    info = analyze_email_address(options.email)
    derived = (
        derive_username_from_email(info["local_part"], is_proton_alias=info["is_proton_alias"])
        if options.derive_username
        else None
    )
    planned_sources: list[str] = []
    skipped_sources: list[str] = []
    one_time_services: list[dict[str, str]] = []

    if options.enable_mx_lookup:
        planned_sources.append("dns_mx (dns.google)")
    if options.enable_leaks:
        planned_sources.extend(["leakcheck", "xposedornot (/v1/breach-analytics)", "hudsonrock_v2", "hibp_catalog"])
    if options.enable_user_scanner:
        planned_sources.append("user-scanner (email-only)")
    if options.enable_ghunt:
        if info["provider_family"] == "google" or options.ghunt_force:
            planned_sources.append("ghunt-masscan (bez Google Maps)")
        elif not info["is_public_domain"]:
            planned_sources.append("ghunt-masscan (warunkowo, jeśli MX = Google Workspace)")
        else:
            skipped_sources.append("ghunt-masscan (domena nie-Google; użyj --check-ghunt aby wymusić)")
    if options.enable_identity:
        planned_sources.extend(["gravatar", "openpgp_vks", "ubuntu_hkp", "gitlab", "github", "keybase"])
    if options.enable_maigret and (derived or options.max_pivots > 0):
        planned_sources.append(f"maigret (max {options.max_pivots} nicków/pivotów)")

    if options.enable_free_apis:
        keys = load_api_keys(keys_file=options.keys_file)
        selected = parse_free_api_providers_arg(options.free_api_providers)
        active = [s for s in keys.configured_services() if s.id in selected]
        for spec in active:
            if options.skip_one_time_credits and spec.quota_type == "one_time_starter":
                skipped_sources.append(f"{spec.id} (skipped_one_time)")
                continue
            if info["is_public_domain"] and spec.id in {
                "ransomware_live",
                "whoisfreaks",
                "whoisxml",
                "securitytrails",
                "shodan",
                "virustotal",
                "urlscan",
                "hunter",
                "snov",
                "tomba",
                "apollo",
                "lusha",
                "rocketreach",
            }:
                skipped_sources.append(f"{spec.id} (skipped_public_domain)")
                continue
            planned_sources.append(f"api_free:{spec.id}")
            if spec.quota_type == "one_time_starter":
                one_time_services.append({"id": spec.id, "name": spec.name, "quota_label": spec.quota_label})
    else:
        skipped_sources.append("need_api_free (nie włączono flagi --need-api-free)")

    est_seconds = 10
    if options.enable_leaks:
        est_seconds += 6
    if options.enable_identity:
        est_seconds += 12
    if options.enable_user_scanner:
        est_seconds += 35
    if options.enable_maigret and derived:
        est_seconds += 25
    if options.enable_ghunt and (info["provider_family"] == "google" or not info["is_public_domain"]):
        est_seconds += 8

    warnings: list[str] = list(info["notes"])
    if one_time_services:
        warnings.append(
            "Uwaga: aktywne usługi z jednorazową pulą kredytów (one_time_starter): "
            + ", ".join(x["id"] for x in one_time_services)
        )

    return {
        "mode": "single_email",
        "email": info["email"],
        "canonical_email": info["canonical_email"],
        "provider_family": info["provider_family"],
        "is_public_domain": info["is_public_domain"],
        "is_proton_alias": info["is_proton_alias"],
        "derived_username": derived,
        "profile": options.scan_profile,
        "unique_emails": 1,
        "domain_count": 1,
        "estimated_calls": {src: 1 for src in planned_sources},
        "planned_sources": planned_sources,
        "skipped_sources": skipped_sources,
        "one_time_services": one_time_services,
        "estimated_seconds": est_seconds,
        "warnings": warnings,
    }


def _track_free(report: SingleEmailReport, spec_id: str, res: dict[str, Any]) -> None:
    status = str(res.get("status") or "error")
    used = float(res.get("credits_used") or 0.0)
    if used > 0:
        report.credits_used[spec_id] = report.credits_used.get(spec_id, 0.0) + used
        if API_REGISTRY[spec_id].quota_type == "one_time_starter":
            report.one_time_credits_used[spec_id] = report.one_time_credits_used.get(spec_id, 0.0) + used
    report.provider_statuses[spec_id] = status
    if status in {"auth_error", "rate_limited", "quota_exhausted", "plan_restricted"} and res.get("error"):
        msg = f"{spec_id}: {res['error']}"
        if msg not in report.warnings:
            report.warnings.append(msg)


def _extract_identifiers(keywords: tuple[str, ...]) -> tuple[str, str]:
    nip = ""
    regon = ""
    for kw in keywords:
        digits = re.sub(r"\D", "", kw)
        if not nip and _NIP_RE.fullmatch(digits):
            nip = digits
        elif not regon and _REGON_RE.fullmatch(digits):
            regon = digits
    return nip, regon


def run_single_email_pipeline(
    options: SingleEmailOptions,
    *,
    cancel_event: threading.Event | None = None,
    on_event: EmitFn | None = None,
    mx_opener: Callable[..., Any] | None = None,
    free_http_client: FreeApiHttpClient | None = None,
    free_cache_override: FreeApiCache | None = None,
    key_store_override: KeyStore | None = None,
    leaks_runner: Callable[..., Any] | None = None,
    identity_runner: Callable[..., Any] | None = None,
    user_scanner_runner: Callable[..., Any] | None = None,
    ghunt_runner: Callable[..., Any] | None = None,
    maigret_runner: Callable[..., Any] | None = None,
) -> SingleEmailReport:
    """Wykonuje 5-etapowe sprawdzenie jednego adresu e-mail (zero generatora permutacji!)."""
    emit = on_event or _noop_emit
    cancelled = cancel_event or threading.Event()

    # ── Etap 1: Analiza lokalna, walidacja i MX ──────────────────────────────
    emit(tr("Local analysis", "Analiza lokalna"), 6, "info", tr(f"Validating and classifying provider for {options.email}...", f"Walidacja i rozpoznawanie dostawcy dla {options.email}..."))
    info = analyze_email_address(options.email)
    email = info["email"]
    local_part = info["local_part"]
    domain = info["domain"]
    derived_username = (
        derive_username_from_email(local_part, is_proton_alias=info["is_proton_alias"])
        if options.derive_username
        else None
    )

    report = SingleEmailReport(
        mode="single_email",
        email=email,
        canonical_email=info["canonical_email"],
        local_part=local_part,
        domain=domain,
        provider_family=info["provider_family"],
        is_public_domain=info["is_public_domain"],
        is_proton_alias=info["is_proton_alias"],
        derived_username=derived_username,
        metadata={
            "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "disclaimer": (
                "Raport v2 gromadzi wyłącznie publiczne metadane (bez haseł, hashy, cookies i surowych logów)."
            ),
            "analysis_notes": info["notes"],
            "derived_from_email": bool(derived_username),
            "dotless_variant": info["dotless_variant"],
        },
    )

    key_store = key_store_override if key_store_override is not None else load_api_keys(keys_file=options.keys_file)
    selected_free = parse_free_api_providers_arg(options.free_api_providers) if options.enable_free_apis else frozenset()

    def _free_enabled(spec_id: str) -> bool:
        if not options.enable_free_apis or spec_id not in selected_free:
            return False
        spec = API_REGISTRY[spec_id]
        if not key_store.has_service(spec):
            report.provider_statuses.setdefault(spec_id, "missing_key")
            return False
        if options.skip_one_time_credits and spec.quota_type == "one_time_starter":
            report.provider_statuses[spec_id] = "skipped_one_time"
            return False
        return True

    if options.enable_mx_lookup and not cancelled.is_set():
        emit("DNS / MX", 12, "info", tr(f"Checking MX records for {domain}...", f"Sprawdzanie rekordów MX dla {domain}..."))
        mx_info = lookup_domain_mx(
            domain,
            timeout=min(6.0, options.timeout),
            proxy_url=options.proxy_url,
            opener=mx_opener,
        )
        report.domain_mx = mx_info
        report.provider_statuses["dns_mx"] = mx_info.get("status", "error")
        if mx_info.get("dead_domain"):
            report.warnings.append("Brak rekordów MX (martwa_domena) — sprawdzono nadal historyczne bazy wycieków.")
        elif mx_info.get("is_google_workspace") and not info["is_public_domain"]:
            emit("DNS / MX", 14, "info", tr(f"Google Workspace detected on {domain} — enabling GHUNT-Masscan.", f"Wykryto Google Workspace na {domain} — odblokowano GHUNT-Masscan."))
    else:
        report.domain_mx = {"status": "disabled", "has_mx": None, "mx_records": [], "is_google_workspace": False}

    owns_cache = free_cache_override is None
    free_cache = free_cache_override if free_cache_override is not None else FreeApiCache()
    free_http = free_http_client or FreeApiHttpClient(
        timeout=options.timeout,
        opener=build_urllib_opener(options.proxy_url),
        secret_redactor=key_store.redact_text,
    )

    breaches_map: dict[str, dict[str, Any]] = {}
    pivots: list[dict[str, str]] = []
    seen_pivots: set[tuple[str, str]] = set()
    extracted_handles: dict[str, None] = {}
    if derived_username:
        extracted_handles.setdefault(derived_username, None)

    def _harvest_artifacts(obj: Any, source_label: str) -> None:
        arts = extract_rich_artifacts(obj, exclude_email=email)
        for em in arts["emails"]:
            _add_pivot(pivots, seen_pivots, "email", em, source_label)
        for u in arts["social_urls"]:
            _add_pivot(pivots, seen_pivots, "profile_url", u, source_label)
        for d in arts["domains"]:
            if d != domain:
                _add_pivot(pivots, seen_pivots, "domain", d, source_label)
        for fp in arts["pgp_fingerprints"]:
            _add_pivot(pivots, seen_pivots, "pgp_fingerprint", fp, source_label)

    single_email_result = EmailResult(
        email=email,
        local_part=local_part,
        domain=domain,
        pattern="single_email",
        score=100,
        pattern_type="single_email",
        source_username=derived_username,
    )

    report.infostealer_summary = {
        "email_hit": False,
        "email_status": "disabled",
        "matched_usernames": [],
        "domain_hit": False,
        "details": None,
    }
    report.registrations = {"registered_sites": [], "categories": {}, "error_count": 0, "ghunt": {"status": "disabled"}}
    report.identity_profiles = {"hard_matches": [], "soft_clues": [], "profiles": {}}
    report.dorking_hits = {"emails": [], "results": []}
    report.domain_context = {}
    report.maigret_hints = {"status": "disabled", "by_username": {}}

    try:
        # ── Etap 2: Wycieki, infostealery i reputacja ────────────────────────
        hr_v3_active = _free_enabled("hudsonrock_v3")
        if options.enable_leaks and not cancelled.is_set():
            emit(tr("Leaks & infostealers", "Wycieki i infostealery"), 24, "info", tr("Checking XposedOrNot (/breach-analytics), LeakCheck, Hudson Rock and HIBP...", "Sprawdzanie XposedOrNot (/breach-analytics), LeakCheck, Hudson Rock i HIBP..."))
            providers = {"leakcheck", "xposedornot", "hibp_catalog"}
            if not hr_v3_active:
                providers.add("hudsonrock")
            leak_opts = LeakOptions(
                providers=frozenset(providers),
                use_hash_leakcheck=options.use_hash_leakcheck,
                deep_limit=1,  # pełny /v1/breach-analytics dla tego 1 adresu!
                timeout=options.timeout,
                use_cache=options.use_cache,
                email_limit=1,
                xon_check_limit=1,
                proxy_url=options.proxy_url,
                user_usernames=(derived_username,) if derived_username else (),
                custom_domains=(domain,) if not info["is_public_domain"] else (),
            )
            _lrun = leaks_runner or run_leak_pipeline
            leaks_rep = _lrun([single_email_result], leak_opts)
            if leaks_rep.assessments:
                ca = leaks_rep.assessments[0]
                for prov, st in ca.provider_statuses.items():
                    report.provider_statuses[prov] = st
                for b in ca.breaches:
                    _merge_breach(
                        breaches_map,
                        name=b.name,
                        title=b.title,
                        date=b.date,
                        domain=b.domain,
                        industry=b.industry,
                        description=b.description,
                        data_classes=b.data_classes,
                        records=b.records,
                        verified=b.verified,
                        sources=b.sources,
                    )
                if not hr_v3_active:
                    ed = strip_sensitive_recursive(ca.infostealer.get("email_details"))
                    if isinstance(ed, dict) and ed.get("stealers") and not ed.get("stealer_records"):
                        from namesur.leaks.providers import extract_hudsonrock_stealers

                        s_recs, os_users = extract_hudsonrock_stealers(ed.get("stealers"))
                        ed["stealer_records"] = s_recs
                        ed["extracted_os_users"] = os_users
                    report.infostealer_summary.update(
                        {
                            "email_hit": bool(ca.infostealer.get("email_hit")),
                            "email_status": ca.infostealer.get("email_status", "not_found"),
                            "matched_usernames": list(ca.infostealer.get("matched_usernames") or []),
                            "domain_hit": bool(ca.infostealer.get("domain_hit")),
                            "details": ed,
                        }
                    )
                    if isinstance(ed, dict):
                        for os_user in ed.get("extracted_os_users") or []:
                            _add_pivot(pivots, seen_pivots, "os_username", str(os_user), "hudsonrock")
                report.raw_api_data["leaks"] = strip_sensitive_recursive(
                    {
                        "exposed_field_categories": ca.exposed_field_categories,
                        "xon_risk": ca.xon_risk,
                        "infostealer": ca.infostealer,
                        "xposedornot_budget": leaks_rep.metadata.get("xposedornot_budget"),
                    }
                )
            for w in leaks_rep.warnings:
                if w not in report.warnings:
                    report.warnings.append(w)

        # Dodatkowe źródła wycieków i reputacji z kluczami (`--need-api-free`)
        if hr_v3_active and not cancelled.is_set():
            hr_client = HudsonRockV3Client(free_http, key_store, free_cache, options.use_cache)
            hr_res = hr_client.search_emails([email])
            _track_free(report, "hudsonrock_v3", hr_res)
            report.raw_api_data["hudsonrock_v3"] = strip_sensitive_recursive(hr_res)
            hit_info = (hr_res.get("hits") or {}).get(email)
            report.infostealer_summary.update(
                {
                    "email_hit": bool(hit_info),
                    "email_status": hr_res.get("status", "not_found"),
                    "details": strip_sensitive_recursive(hit_info),
                }
            )
            if not info["is_public_domain"]:
                dom_hr = hr_client.search_domain(domain)
                _track_free(report, "hudsonrock_v3", dom_hr)
                report.domain_context["hudsonrock_v3"] = strip_sensitive_recursive(dom_hr)
                report.infostealer_summary["domain_hit"] = dom_hr.get("status") == "hit"

        if _free_enabled("enzoic") and not cancelled.is_set():
            ez_res = EnzoicClient(free_http, key_store, free_cache, options.use_cache).check_email(email)
            _track_free(report, "enzoic", ez_res)
            report.raw_api_data["enzoic"] = strip_sensitive_recursive(ez_res)
            for name in ez_res.get("exposures") or []:
                _merge_breach(breaches_map, name=str(name), sources=["enzoic"])

        if _free_enabled("leak_lookup") and not cancelled.is_set():
            ll_res = LeakLookupClient(free_http, key_store, free_cache, options.use_cache).search_email(email)
            _track_free(report, "leak_lookup", ll_res)
            report.raw_api_data["leak_lookup"] = strip_sensitive_recursive(ll_res)
            for name in ll_res.get("breaches") or []:
                _merge_breach(breaches_map, name=str(name), sources=["leak_lookup"])

        if _free_enabled("intelx") and not cancelled.is_set():
            ix_res = IntelXClient(free_http, key_store, free_cache, options.use_cache).search_term(email, max_results=20)
            _track_free(report, "intelx", ix_res)
            report.raw_api_data["intelx"] = strip_sensitive_recursive(ix_res)
            _harvest_artifacts(ix_res, "intelx")

        if _free_enabled("breachdirectory") and not cancelled.is_set():
            bd_res = BreachDirectoryClient(free_http, key_store, free_cache, options.use_cache).search_email(email)
            _track_free(report, "breachdirectory", bd_res)
            report.raw_api_data["breachdirectory"] = strip_sensitive_recursive(bd_res)
            for src_name in bd_res.get("sources") or []:
                _merge_breach(breaches_map, name=str(src_name), sources=["breachdirectory"])

        if _free_enabled("emailrep") and not cancelled.is_set():
            er_res = EmailRepClient(free_http, key_store, free_cache, options.use_cache).check(email)
            _track_free(report, "emailrep", er_res)
            report.raw_api_data["emailrep"] = strip_sensitive_recursive(er_res)
            report.identity_profiles["profiles"]["emailrep"] = strip_sensitive_recursive(er_res)

        if _free_enabled("abstract_email") and not cancelled.is_set():
            ab_res = AbstractEmailClient(free_http, key_store, free_cache, options.use_cache).check(email)
            _track_free(report, "abstract_email", ab_res)
            report.raw_api_data["abstract_email"] = strip_sensitive_recursive(ab_res)

        # ── Etap 3: Rejestracje (user-scanner) i konta Google (GHUNT-Masscan) ─
        if options.enable_user_scanner and not cancelled.is_set():
            emit("User Scanner", 44, "info", tr(f"Checking public registrations for {email} (email-only, no duplicate leak checks)...", f"Pełne sprawdzenie rejestracji dla {email} (email-only, bez dublowania wycieków)..."))
            try:
                from namesur.user_scanner_adapter import UserScannerOptions, run_user_scanner_scan

                us_opts = UserScannerOptions(
                    limit=1,
                    delay=options.user_scanner_delay,
                    concurrency=options.user_scanner_concurrency,
                    request_timeout=options.user_scanner_timeout,
                    cross_scan=options.user_scanner_cross_scan,
                    use_cache=options.use_cache,
                    proxy_url=options.proxy_url,
                )
                _us_run = user_scanner_runner or run_user_scanner_scan
                us_rep = _us_run([email], us_opts)
                report.provider_statuses["user_scanner"] = us_rep.status
                er = us_rep.summaries.get(email)
                if er:
                    reg_sites = [
                        {
                            "site_name": s.site_name,
                            "category": s.category,
                            "url": s.url,
                            "reason": s.reason,
                            "status": "Registered",
                        }
                        for s in (er.hits or [])
                    ]
                    grouped: dict[str, list[dict[str, str]]] = {}
                    for site in reg_sites:
                        grouped.setdefault(site["category"] or "Inne", []).append(site)
                    report.registrations["registered_sites"] = reg_sites
                    report.registrations["categories"] = grouped
                    report.registrations["error_count"] = er.error_count
                    report.registrations["not_registered_count"] = er.not_registered_count
                    report.registrations["skipped_count"] = er.skipped_count
                    report.registrations["total_modules"] = er.total_modules
                    report.registrations["coverage"] = round(er.coverage, 3)
                    report.registrations["incomplete_scan"] = er.incomplete_scan
                    for pv in er.discovered_pivots or []:
                        val = str(pv.get("value") or pv) if isinstance(pv, dict) else str(pv)
                        kind = str(pv.get("type") or "handle") if isinstance(pv, dict) else "handle"
                        _add_pivot(pivots, seen_pivots, kind, val, "user-scanner")
                        if kind in {"username", "handle"} and val and len(val) >= 3:
                            extracted_handles.setdefault(val, None)
                    report.raw_api_data["user_scanner"] = strip_sensitive_recursive(er.to_dict())
            except Exception as exc:
                report.provider_statuses["user_scanner"] = "error"
                report.warnings.append(f"user-scanner: {exc}")

        should_run_ghunt = options.enable_ghunt and (
            info["provider_family"] == "google"
            or bool(report.domain_mx.get("is_google_workspace"))
            or options.ghunt_force
        )
        if should_run_ghunt and not cancelled.is_set():
            emit("GHUNT-Masscan", 56, "info", tr(f"Checking Google account for {email} (Google Maps disabled)...", f"Sprawdzanie konta Google dla {email} (bez Google Maps)..."))
            try:
                from namesur.ghunt_adapter import GHuntOptions, run_ghunt_scan

                gh_opts = GHuntOptions(
                    scope="all",
                    delay=options.ghunt_delay,
                    timeout=options.ghunt_timeout,
                    only_existing=False,
                )
                _gh_run = ghunt_runner or run_ghunt_scan
                gh_res = _gh_run([single_email_result], gh_opts, stream_output=False)
                if gh_res.results:
                    entry = strip_sensitive_recursive(gh_res.results[0])
                    report.registrations["ghunt"] = entry
                    report.provider_statuses["ghunt"] = (
                        "hit" if entry.get("status") == "EXISTS" else "not_found" if entry.get("status") == "NOT_FOUND" else "error"
                    )
                    report.raw_api_data["ghunt"] = entry
                elif gh_res.error_message:
                    report.registrations["ghunt"] = {"status": "error", "error": gh_res.error_message}
                    report.provider_statuses["ghunt"] = "error"
                    report.warnings.append(f"GHunt: {gh_res.error_message}")
            except Exception as exc:
                report.registrations["ghunt"] = {"status": "error", "error": str(exc)}
                report.provider_statuses["ghunt"] = "error"
                report.warnings.append(f"GHunt: {exc}")
        elif options.enable_ghunt:
            report.provider_statuses["ghunt"] = "skipped_non_google"
            report.registrations["ghunt"] = {"status": "skipped_non_google"}

        # ── Etap 4: Tożsamość, dorking dokładnego adresu i pivoty (1 poziom) ─
        if options.enable_identity and not cancelled.is_set():
            emit(tr("Identity & keys", "Tożsamość i klucze"), 68, "info", tr("Checking Gravatar v3, OpenPGP, Ubuntu HKP, GitLab, GitHub and Keybase...", "Sprawdzanie Gravatar v3, OpenPGP, Ubuntu HKP, GitLab, GitHub i Keybase..."))
            try:
                baseline_ca = CandidateAssessment(
                    email=email,
                    local_part=local_part,
                    domain=domain,
                    pattern="single_email",
                    pattern_score=100,
                    score=100,
                    confidence="niskie",
                    source_username=derived_username,
                    pattern_type="single_email",
                )
                id_opts = IdentityOptions(
                    email_limit=1,
                    gitlab_email_limit=1,
                    timeout=options.timeout,
                    github_events=True,
                    use_cache=options.use_cache,
                    proxy_url=options.proxy_url,
                    usernames=tuple(list(extracted_handles.keys())[: max(1, options.max_pivots)]) if extracted_handles else (),
                    custom_domains=(domain,) if not info["is_public_domain"] else (),
                )
                _id_run = identity_runner or run_identity_pipeline
                id_rep = _id_run([baseline_ca], id_opts)
                for prov, st in id_rep.provider_statuses.items():
                    report.provider_statuses[prov] = st
                ev = id_rep.per_email.get(email) or {}
                report.identity_profiles["profiles"].update(strip_sensitive_recursive(ev))
                report.raw_api_data["identity"] = strip_sensitive_recursive(
                    {
                        "per_email": ev,
                        "github_profiles": id_rep.github_profiles,
                        "gitlab_profiles": id_rep.gitlab_profiles,
                        "keybase_profiles": id_rep.keybase_profiles,
                        "discovered_pivots": id_rep.discovered_pivots,
                    }
                )
                for prof in id_rep.github_profiles:
                    _harvest_artifacts(prof, "github")
                    if prof.get("login"):
                        extracted_handles.setdefault(str(prof["login"]), None)
                for prof in id_rep.gitlab_profiles:
                    _harvest_artifacts(prof, "gitlab")
                for prof in id_rep.keybase_profiles:
                    _harvest_artifacts(prof, "keybase")
                for pv in id_rep.discovered_pivots:
                    _add_pivot(pivots, seen_pivots, str(pv.get("type") or "pivot"), str(pv.get("value") or ""), str(pv.get("source") or "identity"))

                # Wyjątek Gravatara: jeśli Gmail/Proton ma kropki/separatory, sprawdź także wariant bez kropek!
                dotless = info["dotless_variant"]
                if dotless and dotless != email and not _free_enabled("gravatar") and identity_runner is None:
                    gv_http = IdentityHttpClient(
                        user_agent="namesur-osint/1.0 (Python-urllib; identity)",
                        timeout=options.timeout,
                        opener=build_urllib_opener(options.proxy_url),
                    )
                    gv_cache = IdentityCache()
                    gv_res = GravatarClient(gv_http, gv_cache, id_opts).lookup_email(dotless)
                    gv_cache.close()
                    if gv_res.status == "hit":
                        report.identity_profiles["profiles"]["gravatar_dotless_variant"] = strip_sensitive_recursive(gv_res.data)
                        _harvest_artifacts(gv_res.data, "gravatar_dotless")
                        report.provider_statuses["gravatar"] = "hit"
            except Exception as exc:
                report.warnings.append(f"identity: {exc}")

        # Rozszerzone źródła z kluczami (Etap 4): Gravatar v3 key, GitHub PAT, GitLab PAT, StackExchange, dorking, SMTP, PDL, B2B
        if _free_enabled("gravatar") and not cancelled.is_set():
            gv_client = GravatarKeyClient(free_http, key_store, free_cache, options.use_cache)
            gv_res = gv_client.fetch_profile(email)
            _track_free(report, "gravatar_key", gv_res)
            if gv_res.get("status") == "hit":
                report.identity_profiles["profiles"]["gravatar_extended"] = strip_sensitive_recursive(gv_res.get("profile"))
                _harvest_artifacts(gv_res.get("profile"), "gravatar")
            if info["dotless_variant"] and info["dotless_variant"] != email:
                gv_alt = gv_client.fetch_profile(info["dotless_variant"])
                if gv_alt.get("status") == "hit":
                    report.identity_profiles["profiles"]["gravatar_dotless_extended"] = strip_sensitive_recursive(gv_alt.get("profile"))
                    _harvest_artifacts(gv_alt.get("profile"), "gravatar_dotless")

        if _free_enabled("github") and not cancelled.is_set():
            gh_pat = GitHubPatClient(free_http, key_store, free_cache, options.use_cache)
            code_res = gh_pat.search_code_emails(f'"{email}"')
            _track_free(report, "github_code", code_res)
            report.raw_api_data["github_code"] = strip_sensitive_recursive(code_res)
            _harvest_artifacts(code_res, "github_code")
            if derived_username:
                gql_res = gh_pat.fetch_user_graphql(derived_username)
                report.raw_api_data["github_graphql"] = strip_sensitive_recursive(gql_res)
                _harvest_artifacts(gql_res, "github_graphql")

        if _free_enabled("gitlab") and derived_username and not cancelled.is_set():
            gl_res = GitLabPatClient(free_http, key_store, free_cache, options.use_cache).search_users(derived_username)
            _track_free(report, "gitlab_pat", gl_res)
            report.raw_api_data["gitlab_pat"] = strip_sensitive_recursive(gl_res)
            _harvest_artifacts(gl_res, "gitlab")

        if _free_enabled("stackexchange") and derived_username and not cancelled.is_set():
            se_res = StackExchangeClient(free_http, key_store, free_cache, options.use_cache).search_users(derived_username)
            _track_free(report, "stackexchange", se_res)
            report.raw_api_data["stackexchange"] = strip_sensitive_recursive(se_res)
            _harvest_artifacts(se_res, "stackexchange")

        # Dorking dokładnego adresu (Tavily / SerpApi / Serper)
        dork_emails: dict[str, None] = {}
        dork_results: list[dict[str, Any]] = []
        dork_query = f'"{email}"'
        for sid, cls in (("tavily", TavilyClient), ("serpapi", SerpApiClient), ("serper", SerperClient)):
            if not _free_enabled(sid) or cancelled.is_set():
                continue
            res = cls(free_http, key_store, free_cache, options.use_cache).search(dork_query, max_results=10) if sid == "tavily" else cls(free_http, key_store, free_cache, options.use_cache).search(dork_query, num=10)
            _track_free(report, sid, res)
            report.raw_api_data[sid] = strip_sensitive_recursive(res)
            arts = res.get("artifacts") or {}
            for em in arts.get("emails") or []:
                dork_emails.setdefault(str(em).lower(), None)
                if str(em).lower() != email:
                    _add_pivot(pivots, seen_pivots, "email", str(em).lower(), sid)
            for item in res.get("results") or []:
                dork_results.append({**item, "source": sid})
            _harvest_artifacts(res, sid)
        report.dorking_hits = {"emails": list(dork_emails.keys()), "results": dork_results[:30]}

        # Kaskada weryfikacji dostarczalności (ZeroBounce -> Bouncer -> Mailboxlayer)
        verifiers = [(v, c) for v, c in (("zerobounce", ZeroBounceClient), ("bouncer", BouncerClient), ("mailboxlayer", MailboxlayerClient)) if _free_enabled(v)]
        if verifiers and not cancelled.is_set():
            v_id, v_cls = verifiers[0]
            v_res = v_cls(free_http, key_store, free_cache, options.use_cache).verify(email)
            _track_free(report, v_id, v_res)
            if v_res.get("status") in {"quota_exhausted", "rate_limited", "auth_error", "error"} and len(verifiers) > 1:
                fb_id, fb_cls = verifiers[1]
                v_res = fb_cls(free_http, key_store, free_cache, options.use_cache).verify(email)
                _track_free(report, fb_id, v_res)
            report.raw_api_data["deliverability"] = strip_sensitive_recursive(v_res)

        if _free_enabled("pdl") and not cancelled.is_set():
            pdl_res = PDLClient(free_http, key_store, free_cache, options.use_cache).enrich(email=email)
            _track_free(report, "pdl", pdl_res)
            report.raw_api_data["pdl"] = strip_sensitive_recursive(pdl_res)
            if pdl_res.get("status") == "hit":
                report.identity_profiles["profiles"]["pdl"] = strip_sensitive_recursive(pdl_res)

        # B2B finders wyłącznie dla domen firmowych!
        if not info["is_public_domain"] and not cancelled.is_set():
            parts = [p for p in re.split(r"[._-]+", local_part) if p.isalpha() and len(p) >= 2]
            if len(parts) >= 2:
                fn, ln = parts[0], parts[1]
                for b_id, fn_call in (
                    ("hunter", lambda: HunterClient(free_http, key_store, free_cache, options.use_cache).find_email(domain, fn, ln)),
                    ("snov", lambda: SnovClient(free_http, key_store, free_cache, options.use_cache).find_email(domain, fn, ln)),
                    ("tomba", lambda: TombaClient(free_http, key_store, free_cache, options.use_cache).find_email(domain, fn, ln)),
                    ("apollo", lambda: ApolloClient(free_http, key_store, free_cache, options.use_cache).match_person(fn, ln, domain)),
                    ("lusha", lambda: LushaClient(free_http, key_store, free_cache, options.use_cache).lookup(fn, ln, domain)),
                    ("rocketreach", lambda: RocketReachClient(free_http, key_store, free_cache, options.use_cache).lookup(f"{fn} {ln}", domain)),
                ):
                    if _free_enabled(b_id):
                        b_res = fn_call()
                        _track_free(report, b_id, b_res)
                        report.raw_api_data[b_id] = strip_sensitive_recursive(b_res)
        else:
            for b_id in ("hunter", "snov", "tomba", "apollo", "lusha", "rocketreach"):
                if options.enable_free_apis and b_id in selected_free and b_id not in report.provider_statuses:
                    report.provider_statuses[b_id] = "skipped_public_domain"

        # Maigret (1 poziom, maks. --max-pivots unikalnych nicków — WYŁĄCZNIE jako miękka poszlaka!)
        pivot_nicks = list(extracted_handles.keys())[: max(0, options.max_pivots)]
        if options.enable_maigret and pivot_nicks and not cancelled.is_set():
            emit(tr("Maigret (clues)", "Maigret (poszlaki)"), 82, "info", tr(f"Checking up to {len(pivot_nicks)} handle(s) in maigret: {', '.join(pivot_nicks)}...", f"Sprawdzanie maks. {len(pivot_nicks)} nicków w maigret: {', '.join(pivot_nicks)}..."))
            try:
                from namesur.maigret_adapter import MaigretOptions, run_maigret_scan

                mg_opts = MaigretOptions(
                    top_sites=options.maigret_top_sites,
                    request_timeout=options.maigret_timeout,
                    use_cache=options.use_cache,
                    proxy_url=options.proxy_url,
                )
                _mg_run = maigret_runner or run_maigret_scan
                mg_rep = _mg_run(tuple(pivot_nicks), mg_opts)
                report.provider_statuses["maigret"] = mg_rep.status
                mg_dict = strip_sensitive_recursive(mg_rep.to_dict())
                report.maigret_hints = {
                    "status": mg_rep.status,
                    "note": "Dodatkowe poszlaki po nicku — nie stanowią twardego dowodu dla adresu e-mail.",
                    "queried_usernames": pivot_nicks,
                    "by_username": mg_dict.get("usernames") or {},
                }
                for un, uinfo in (mg_dict.get("usernames") or {}).items():
                    for pv in (uinfo.get("discovered_pivots") or []):
                        val = str(pv.get("value") or pv) if isinstance(pv, dict) else str(pv)
                        kind = str(pv.get("type") or "link") if isinstance(pv, dict) else "link"
                        _add_pivot(pivots, seen_pivots, kind, val, f"maigret:{un}")
            except Exception as exc:
                report.provider_statuses["maigret"] = "error"
                report.warnings.append(f"maigret: {exc}")
        elif options.enable_maigret:
            report.provider_statuses["maigret"] = "skipped_no_safe_username"

        # ── Etap 5: Kontekst domeny (wyłącznie domeny własne/firmowe!) ───────
        if not info["is_public_domain"] and not cancelled.is_set():
            emit(tr("Domain context", "Kontekst domeny"), 91, "info", tr(f"Checking WHOIS / DNS / reputation for corporate domain {domain}...", f"Sprawdzanie WHOIS / DNS / reputacji domeny firmowej {domain}..."))
            nip, regon = _extract_identifiers(options.context_keywords)
            for dom_id, fn_dom in (
                ("ransomware_live", lambda: RansomwareLiveClient(free_http, key_store, free_cache, options.use_cache).check_domain(domain)),
                ("whoisfreaks", lambda: WhoisFreaksClient(free_http, key_store, free_cache, options.use_cache).historical_whois(domain)),
                ("whoisxml", lambda: WhoisXMLClient(free_http, key_store, free_cache, options.use_cache).historical_whois(domain)),
                ("securitytrails", lambda: SecurityTrailsClient(free_http, key_store, free_cache, options.use_cache).subdomains(domain)),
                ("shodan", lambda: ShodanClient(free_http, key_store, free_cache, options.use_cache).domain_info(domain)),
                ("virustotal", lambda: VirusTotalClient(free_http, key_store, free_cache, options.use_cache).domain_report(domain)),
                ("urlscan", lambda: URLScanClient(free_http, key_store, free_cache, options.use_cache).search_domain(domain)),
            ):
                if _free_enabled(dom_id):
                    d_res = fn_dom()
                    _track_free(report, dom_id, d_res)
                    report.domain_context[dom_id] = strip_sensitive_recursive(d_res)
                    _harvest_artifacts(d_res, dom_id)
            if _free_enabled("ceidg") and (nip or options.context_keywords):
                c_res = CeidgClient(free_http, key_store, free_cache, options.use_cache).search(nip=nip)
                _track_free(report, "ceidg", c_res)
                report.domain_context["ceidg"] = strip_sensitive_recursive(c_res)
            if _free_enabled("gus_regon") and (nip or regon):
                g_res = GusRegonClient(free_http, key_store, free_cache, options.use_cache).search_entity(nip=nip, regon=regon)
                _track_free(report, "gus_regon", g_res)
                report.domain_context["gus_regon"] = strip_sensitive_recursive(g_res)
        else:
            for dom_id in ("ransomware_live", "whoisfreaks", "whoisxml", "securitytrails", "shodan", "virustotal", "urlscan"):
                if options.enable_free_apis and dom_id in selected_free and dom_id not in report.provider_statuses:
                    report.provider_statuses[dom_id] = "skipped_public_domain"

    finally:
        if owns_cache:
            free_cache.close()

    if cancelled.is_set():
        report.aborted = True
        report.warnings.append("Skan v2 został zatrzymany przez użytkownika — zachowano częściowe wyniki.")

    # Chronologiczna oś czasu wycieków (od najstarszego do najnowszego)
    report.breach_timeline = sorted(
        breaches_map.values(),
        key=lambda item: (item["date"] or "9999", item["name"].lower()),
    )
    report.discovered_pivots = pivots[:50]
    report.warnings = [key_store.redact_text(w) for w in report.warnings]
    report.assessment = _build_dossier_assessment(report)
    emit(
        tr("Done", "Zakończono"),
        100,
        "info",
        tr(
            f"Report v2 ready: {translate_status_value(report.assessment['existence_status'])} / risk: {translate_status_value(report.assessment['exposure_risk'])}.",
            f"Raport v2 gotowy: {report.assessment['existence_status']} / ryzyko: {report.assessment['exposure_risk']}.",
        ),
    )
    return report


def _build_dossier_assessment(report: SingleEmailReport) -> dict[str, Any]:
    """Buduje 4-częściowe podsumowanie dossier (bez mieszania poszlak nicku z dowodem e-mail)."""
    existence_reasons: list[str] = []
    strong_hits = 0
    medium_hits = 0

    ghunt = report.registrations.get("ghunt") or {}
    if ghunt.get("status") == "EXISTS":
        strong_hits += 1
        existence_reasons.append("GHunt potwierdził istniejące konto Google.")
    prof = report.identity_profiles.get("profiles") or {}
    if (prof.get("openpgp_vks") or {}).get("status") == "hit":
        strong_hits += 1
        existence_reasons.append("Zweryfikowany klucz OpenPGP na keys.openpgp.org.")
    if (prof.get("gravatar") or {}).get("status") == "hit" or prof.get("gravatar_extended") or prof.get("gravatar_dotless_variant") or prof.get("gravatar_dotless_extended"):
        strong_hits += 1
        existence_reasons.append("Aktywny profil Gravatar v3 dla tego adresu.")
    reg_cnt = len(report.registrations.get("registered_sites") or [])
    if reg_cnt >= 2:
        strong_hits += 1
        existence_reasons.append(f"Zarejestrowany w {reg_cnt} publicznych serwisach (user-scanner).")
    elif reg_cnt == 1:
        medium_hits += 1
        existence_reasons.append("Zarejestrowany w 1 serwisie (user-scanner).")

    deliv = report.raw_api_data.get("deliverability") or {}
    deliv_status = str(deliv.get("deliverability") or "").lower()
    catch_all = bool(deliv.get("catch_all"))
    if catch_all:
        existence_reasons.append("Domena catch-all — sam status SMTP nie dowodzi istnienia skrzynki.")
    elif deliv_status in {"valid", "deliverable"}:
        strong_hits += 1
        existence_reasons.append("Weryfikacja dostarczalności SMTP: skrzynka aktywna (valid).")

    if report.breach_timeline:
        medium_hits += 1
        existence_reasons.append(f"Adres występował w {len(report.breach_timeline)} historycznych wyciekach.")

    if deliv_status in {"invalid", "undeliverable"} and strong_hits == 0:
        existence_status = "niedostarczalny"
    elif report.aborted:
        existence_status = "niepełny_skan"
    elif strong_hits >= 1:
        existence_status = "potwierdzone_wysoko"
    elif medium_hits >= 1:
        existence_status = "prawdopodobne"
    elif any(st in {"not_found", "ok"} for st in report.provider_statuses.values()):
        existence_status = "brak_sygnałów"
    else:
        existence_status = "niepełny_skan"

    # Ryzyko ekspozycji
    pastes_cnt = int((report.raw_api_data.get("intelx") or {}).get("count") or 0)
    stealer_hit = bool(report.infostealer_summary.get("email_hit"))
    breach_cnt = len(report.breach_timeline)
    checked_leaks = any(
        report.provider_statuses.get(p) in {"hit", "not_found"}
        for p in ("leakcheck", "xposedornot", "hudsonrock", "hudsonrock_v3", "enzoic", "leak_lookup", "breachdirectory")
    )
    if stealer_hit or breach_cnt >= 3:
        exposure_risk = "wysokie"
    elif breach_cnt >= 1 or pastes_cnt > 0:
        exposure_risk = "średnie"
    elif checked_leaks:
        exposure_risk = "brak_trafień"
    else:
        exposure_risk = "nie_sprawdzono"

    dates = sorted(b["date"] for b in report.breach_timeline if b.get("date"))
    date_span = f"{dates[0]} -> {dates[-1]}" if len(dates) >= 2 else (dates[0] if dates else "")

    data_cats: dict[str, None] = {}
    for b in report.breach_timeline:
        for dc in b.get("data_classes") or []:
            data_cats.setdefault(str(dc), None)
    for dc in (report.raw_api_data.get("leaks") or {}).get("exposed_field_categories") or []:
        data_cats.setdefault(str(dc), None)

    # Rozdzielenie twardych dopasowań po e-mailu od miękkich poszlak po nicku
    hard_matches: list[str] = []
    for key in ("gravatar", "gravatar_extended", "gravatar_dotless_variant", "gravatar_dotless_extended", "openpgp_vks", "ubuntu_hkp", "pdl", "emailrep"):
        val = prof.get(key)
        if val and (not isinstance(val, dict) or val.get("status") != "not_found"):
            hard_matches.append(key)
    if report.dorking_hits.get("results"):
        hard_matches.append("dorking")

    soft_clues: list[str] = []
    for un, info in (report.maigret_hints.get("by_username") or {}).items():
        if isinstance(info, dict) and info.get("found_count", 0) > 0:
            soft_clues.append(f"maigret:{un} ({info['found_count']})")

    report.identity_profiles["hard_matches"] = hard_matches
    report.identity_profiles["soft_clues"] = soft_clues

    return {
        "existence_status": existence_status,
        "existence_reasons": existence_reasons,
        "exposure_risk": exposure_risk,
        "breach_count": breach_cnt,
        "pastes_count": pastes_cnt,
        "infostealer_hit": stealer_hit,
        "date_span": date_span,
        "data_categories": list(data_cats.keys()),
        "catch_all": catch_all,
        "deliverability_status": deliv_status,
        "identity_summary": {
            "hard_matches": hard_matches,
            "soft_clues": soft_clues,
        },
    }
