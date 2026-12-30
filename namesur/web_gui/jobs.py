"""Menadżer zadań skanowania w tle dla Web UI (cienki adapter nad silnikiem namesur)."""

from __future__ import annotations

import json
import queue
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from namesur import __version__
from namesur.config import SCAN_PROFILES, estimate_scan_plan
from namesur.domains import DOMAIN_PRESETS, filter_popular_domains, resolve_domains
from namesur.formatters import format_result
from namesur.free_apis.keys import load_api_keys
from namesur.free_apis.pipeline import (
    FreeApiOptions,
    apply_free_apis_to_assessments,
    merge_free_apis_into_report,
    parse_free_api_providers_arg,
    run_free_api_pipeline,
)
from namesur.free_apis.registry import API_REGISTRY, ALL_FREE_API_IDS
from namesur.generator import generate_emails
from namesur.leaks.formatters import format_leaks_result
from namesur.leaks.models import (
    ALL_LEAK_PROVIDERS,
    CandidateAssessment,
    LeakOptions,
    LeaksReport,
)
from namesur.leaks.pipeline import extract_birth_years, parse_providers_arg, run_leak_pipeline
from namesur.models import DepthLevel, GenerationInput, GenerationResult, OutputFormat
from namesur.normalize import split_raw_values
from namesur.proxy import get_effective_proxy, validate_proxy_url
from namesur.single_email import (
    SingleEmailOptions,
    SingleEmailReport,
    build_single_email_plan,
    format_single_email_result,
    run_single_email_pipeline,
)

DEFAULT_WEB_SESSIONS_DIR = Path.home() / ".cache" / "namesur_osint" / "web_sessions"
MAX_STORED_LOGS = 500
MAX_SAVED_SESSIONS = 25


class ScanConflictError(RuntimeError):
    """Rzucany, gdy inny skan jest już aktywny."""


class ScanNotFoundError(KeyError):
    """Rzucany, gdy wskazany `scan_id` nie istnieje."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _split_input_list(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, (list, tuple)):
        items = [str(x).strip() for x in raw if str(x).strip()]
    else:
        items = [str(raw).strip()] if str(raw).strip() else []
    out: list[str] = []
    for chunk in split_raw_values(items):
        for part in chunk.split():
            val = part.strip()
            if val:
                out.append(val)
    return tuple(out)


def parse_scan_payload(payload: dict[str, Any]) -> tuple[GenerationInput, dict[str, Any]]:
    """Buduje `GenerationInput` i słownik opcji integracji z JSON z formularza Web UI."""
    first_names = _split_input_list(payload.get("first_names"))
    last_names = _split_input_list(payload.get("last_names"))
    usernames = _split_input_list(payload.get("usernames"))
    keywords = _split_input_list(payload.get("keywords"))
    numbers = _split_input_list(payload.get("numbers"))
    custom_domains = list(_split_input_list(payload.get("custom_domains")))

    presets_raw = payload.get("presets") or []
    if isinstance(presets_raw, str):
        preset_list = [p.strip().lower() for p in presets_raw.split(",") if p.strip()]
    elif isinstance(presets_raw, list):
        preset_list = [str(p).strip().lower() for p in presets_raw if str(p).strip()]
    else:
        preset_list = []

    if not any((first_names, last_names, usernames, keywords)):
        raise ValueError("Podaj przynajmniej imię, nazwisko, username lub słowo kluczowe.")

    preset_arg = ",".join(preset_list) if preset_list else (None if custom_domains else "pl")
    domains = resolve_domains(preset=preset_arg, custom_domains=custom_domains or None)
    if bool(payload.get("popular_only", False)):
        filtered = filter_popular_domains(domains, keep_custom=True)
        if not filtered:
            raise ValueError("Po zastosowaniu filtra najpopularniejszych domen nie pozostała żadna domena.")
        domains = filtered

    scan_profile = str(payload.get("scan_profile") or "medium").strip().lower()
    if scan_profile not in SCAN_PROFILES:
        raise ValueError(f"Nieznany profil skanu: {scan_profile}.")
    profile_spec = SCAN_PROFILES[scan_profile]

    depth_str = str(payload.get("depth") or profile_spec.default_depth).strip().lower()
    try:
        depth = DepthLevel(depth_str)
    except ValueError as exc:
        raise ValueError(f"Nieznana głębokość: {depth_str}.") from exc

    raw_limit = payload.get("max_results", profile_spec.local_limit)
    try:
        limit = int(raw_limit)
    except (TypeError, ValueError) as exc:
        raise ValueError("Limit wyników musi być liczbą całkowitą.") from exc
    if limit < 0 or limit > 50_000:
        raise ValueError("Limit wyników musi mieścić się w zakresie 0..50000.")

    proxy_raw = str(payload.get("proxy") or "").strip()
    proxy_url = validate_proxy_url(proxy_raw) if proxy_raw else get_effective_proxy(None)

    gen_input = GenerationInput(
        first_names=first_names,
        last_names=last_names,
        keywords=keywords,
        numbers=numbers,
        usernames=usernames,
        domains=tuple(domains),
        depth=depth,
        expand_years=bool(payload.get("expand_years", True)),
        validate_providers=bool(payload.get("strict_providers", True)),
        limit=limit,
    )

    leaks_providers_raw = payload.get("leaks_providers")
    if isinstance(leaks_providers_raw, list):
        leaks_providers_str = ",".join(str(x).strip() for x in leaks_providers_raw if str(x).strip())
    elif isinstance(leaks_providers_raw, str):
        leaks_providers_str = leaks_providers_raw
    else:
        leaks_providers_str = ",".join(ALL_LEAK_PROVIDERS)

    id_providers_raw = payload.get("identity_providers")
    if isinstance(id_providers_raw, list):
        id_providers_str = ",".join(str(x).strip() for x in id_providers_raw if str(x).strip())
    elif isinstance(id_providers_raw, str):
        id_providers_str = id_providers_raw
    else:
        id_providers_str = "gravatar,openpgp,ubuntu_hkp,gitlab,github,keybase"

    free_providers_raw = payload.get("free_api_providers")
    if isinstance(free_providers_raw, list):
        free_providers_str = ",".join(str(x).strip() for x in free_providers_raw if str(x).strip())
    elif isinstance(free_providers_raw, str):
        free_providers_str = free_providers_raw
    else:
        free_providers_str = ""

    us_cats_raw = payload.get("user_scanner_categories") or ""
    us_mods_raw = payload.get("user_scanner_modules") or ""

    def _clamp_int(val: Any, default: int, lo: int, hi: int) -> int:
        try:
            n = int(val)
        except (TypeError, ValueError):
            return default
        return max(lo, min(hi, n))

    def _clamp_float(val: Any, default: float, lo: float, hi: float) -> float:
        try:
            x = float(val)
        except (TypeError, ValueError):
            return default
        return max(lo, min(hi, x))

    options: dict[str, Any] = {
        "scan_profile": scan_profile,
        "proxy_url": proxy_url,
        "use_cache": not bool(payload.get("no_cache", False)),
        "skip_one_time_credits": bool(payload.get("skip_one_time_credits", False)),
        "enable_ghunt": bool(payload.get("enable_ghunt", False)),
        "ghunt_scope": str(payload.get("ghunt_scope") or "all").lower()
        if str(payload.get("ghunt_scope") or "all").lower() in {"all", "google"}
        else "all",
        "ghunt_delay": _clamp_float(payload.get("ghunt_delay"), 2.0, 0.0, 30.0),
        "ghunt_timeout": _clamp_int(payload.get("ghunt_timeout"), 60, 10, 300),
        "enable_leaks": bool(payload.get("enable_leaks", False)),
        "leaks_providers": leaks_providers_str,
        "leaks_use_hash": bool(payload.get("leaks_use_hash", True)),
        "leaks_deep_limit": _clamp_int(payload.get("leaks_deep_limit"), profile_spec.xon_deep_limit, 0, 100),
        "leaks_timeout": _clamp_float(payload.get("leaks_timeout"), 15.0, 2.0, 60.0),
        "enable_user_scanner": bool(payload.get("enable_user_scanner", False)),
        "user_scanner_limit": _clamp_int(payload.get("user_scanner_limit"), profile_spec.user_scanner_limit, 0, 100),
        "user_scanner_categories": tuple(c.strip() for c in str(us_cats_raw).split(",") if c.strip()),
        "user_scanner_modules": tuple(m.strip() for m in str(us_mods_raw).split(",") if m.strip()),
        "user_scanner_delay": _clamp_float(payload.get("user_scanner_delay"), 0.5, 0.0, 10.0),
        "user_scanner_concurrency": _clamp_int(payload.get("user_scanner_concurrency"), 6, 1, 500),
        "user_scanner_timeout": _clamp_int(payload.get("user_scanner_timeout"), 15, 3, 120),
        "user_scanner_cross_scan": bool(payload.get("user_scanner_cross_scan", profile_spec.user_scanner_cross_scan)),
        "enable_maigret": bool(payload.get("enable_maigret", False)),
        "maigret_top_sites": _clamp_int(payload.get("maigret_top_sites"), profile_spec.maigret_top_sites, 10, 1000),
        "maigret_timeout": _clamp_int(payload.get("maigret_timeout"), 12, 3, 60),
        "maigret_save_raw": bool(payload.get("maigret_save_raw", False)),
        "enable_identity": bool(payload.get("enable_identity", False)),
        "identity_providers": id_providers_str,
        "identity_email_limit": _clamp_int(payload.get("identity_email_limit"), profile_spec.identity_email_limit, 0, 300),
        "identity_timeout": _clamp_float(payload.get("identity_timeout"), 10.0, 2.0, 60.0),
        "identity_github_events": bool(payload.get("identity_github_events", False)),
        "enable_free_apis": bool(payload.get("enable_free_apis", False)),
        "free_api_providers": free_providers_str,
        "keys_file": str(payload.get("keys_file") or "").strip() or None,
    }
    return gen_input, options


def parse_single_email_payload(payload: dict[str, Any]) -> SingleEmailOptions:
    """Buduje `SingleEmailOptions` z JSON z formularza v2 w Web UI."""
    raw_email = str(payload.get("email") or "").strip()
    if not raw_email:
        raise ValueError("Podaj adres e-mail do sprawdzenia (tryb v2).")
    proxy_raw = str(payload.get("proxy") or "").strip()
    proxy_url = validate_proxy_url(proxy_raw) if proxy_raw else get_effective_proxy(None)
    scan_profile = str(payload.get("scan_profile") or "medium").strip().lower()
    if scan_profile not in SCAN_PROFILES:
        scan_profile = "medium"
    try:
        max_pivots = max(0, min(10, int(payload.get("max_pivots", 3))))
    except (TypeError, ValueError):
        max_pivots = 3
    return SingleEmailOptions(
        email=raw_email,
        enable_leaks=bool(payload.get("enable_leaks", True)),
        enable_identity=bool(payload.get("enable_identity", True)),
        enable_user_scanner=bool(payload.get("enable_user_scanner", True)),
        enable_ghunt=bool(payload.get("enable_ghunt", True)),
        enable_maigret=bool(payload.get("enable_maigret", True)),
        enable_free_apis=bool(payload.get("enable_free_apis", False)),
        derive_username=bool(payload.get("derive_username", True)),
        max_pivots=max_pivots,
        use_hash_leakcheck=bool(payload.get("leaks_use_hash", True)),
        use_cache=not bool(payload.get("no_cache", False)),
        skip_one_time_credits=bool(payload.get("skip_one_time_credits", False)),
        scan_profile=scan_profile,
        proxy_url=proxy_url,
        keys_file=str(payload.get("keys_file") or "").strip() or None,
        ghunt_force=bool(payload.get("ghunt_force", False)),
        free_api_providers=str(payload.get("free_api_providers") or ""),
        context_keywords=_split_input_list(payload.get("keywords")),
    )


def build_plan_from_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Wykonuje `dry-run` dla v1 lub v2 bez wysyłania zapytań sieciowych."""
    if str(payload.get("mode") or "v1").strip().lower() == "single_email":
        return build_single_email_plan(parse_single_email_payload(payload))
    gen_input, opts = parse_scan_payload(payload)
    profile = SCAN_PROFILES[opts["scan_profile"]]
    gen_res = generate_emails(gen_input)
    plan = estimate_scan_plan(
        profile=profile,
        unique_email_count=len(gen_res.emails),
        domains=list(gen_input.domains),
        enable_ghunt=opts["enable_ghunt"],
        enable_leaks=opts["enable_leaks"],
        enable_identity=opts["enable_identity"],
        enable_user_scanner=opts["enable_user_scanner"],
        enable_maigret=opts["enable_maigret"],
        usernames_count=len(gen_input.usernames),
        leaks_deep_limit=opts["leaks_deep_limit"],
        identity_email_limit=opts["identity_email_limit"],
        user_scanner_limit=opts["user_scanner_limit"],
        maigret_top_sites=opts["maigret_top_sites"],
    )

    one_time_active: list[dict[str, Any]] = []
    if opts["enable_free_apis"]:
        key_store = load_api_keys(keys_file=opts["keys_file"])
        selected = parse_free_api_providers_arg(opts["free_api_providers"])
        active = [s for s in key_store.configured_services() if s.id in selected]
        plan["free_apis_active_count"] = len(active)
        plan["free_apis_active"] = [s.id for s in active]
        if not opts["skip_one_time_credits"]:
            for s in active:
                if s.quota_type == "one_time_starter":
                    one_time_active.append(
                        {"id": s.id, "name": s.name, "quota_label": s.quota_label}
                    )
        if not active:
            plan["warnings"].append(
                "Brak skonfigurowanych kluczy API dla --need-api-free. Dodaj klucze w zakładce 'Klucze API'."
            )
        elif one_time_active:
            names = ", ".join(x["id"] for x in one_time_active)
            plan["warnings"].append(
                f"Uwaga: aktywne usługi z pulą jednorazową (one_time_starter): {names}."
            )
    else:
        plan["free_apis_active_count"] = 0
        plan["free_apis_active"] = []

    plan["one_time_services"] = one_time_active
    plan["total_raw"] = gen_res.total_raw
    plan["total_valid_unique"] = gen_res.total_valid_unique
    plan["truncated"] = gen_res.truncated
    plan["depth"] = gen_input.depth.value
    plan["preview_emails"] = [e.email for e in gen_res.emails[:10]]
    return plan


def _build_offline_report(gen_res: GenerationResult, gen_input: GenerationInput) -> LeaksReport:
    assessments = [
        CandidateAssessment(
            email=item.email,
            local_part=item.local_part,
            domain=item.domain,
            pattern=item.pattern,
            pattern_score=item.score,
            score=item.score,
            confidence="nie_sprawdzono",
            reasons=[f"Wzorzec lokalny: {item.pattern} ({item.score}/100)."],
            source_username=item.source_username,
            pattern_type=item.pattern_type,
        )
        for item in gen_res.emails
    ]
    return LeaksReport(
        assessments=assessments,
        metadata={
            "disclaimer": (
                "Wyniki wygenerowane lokalnie (tryb offline, bez zapytań sieciowych)."
            ),
            "candidates_input": gen_res.total_raw,
            "candidates_unique": len(assessments),
            "duplicates_removed_before_network": max(0, gen_res.total_raw - gen_res.total_valid_unique),
            "enabled_providers": [],
            "leakcheck_hashed": False,
            "catalogs": {},
            "depth": gen_input.depth.value,
            "offline": True,
        },
    )


def _ensure_report(
    existing: LeaksReport | None,
    gen_res: GenerationResult,
    ghunt_entries: list[dict[str, Any]] | None,
) -> LeaksReport:
    if existing is not None:
        return existing
    from namesur.user_scanner_adapter import build_baseline_assessments

    baseline = build_baseline_assessments(gen_res.emails, ghunt_results=ghunt_entries)
    return LeaksReport(
        assessments=baseline,
        metadata={
            "disclaimer": (
                "Ranking stanowi heurystyczne typowanie prawdopodobieństwa oparte na "
                "publicznych metadatach, a nie dowód własności adresu."
            ),
            "candidates_input": len(gen_res.emails),
            "candidates_unique": len(baseline),
            "duplicates_removed_before_network": max(0, len(gen_res.emails) - len(baseline)),
            "enabled_providers": [],
            "leakcheck_hashed": False,
            "catalogs": {},
        },
    )


@dataclass
class ScanJob:
    """Stan pojedynczego zadania skanowania."""

    scan_id: str
    label: str
    created_at: str
    mode: str = "v1"  # v1 | single_email
    status: str = "queued"  # queued | running | completed | cancelled | error
    stage: str = "Inicjalizacja"
    progress: int = 0
    error_message: str = ""
    finished_at: str | None = None
    counters: dict[str, int] = field(
        default_factory=lambda: {"generated": 0, "unique": 0, "signals": 0, "warnings": 0, "errors": 0}
    )
    logs: list[dict[str, str]] = field(default_factory=list)
    report: LeaksReport | None = None
    single_report: SingleEmailReport | None = None
    gen_result: GenerationResult | None = None
    gen_depth: DepthLevel = DepthLevel.STANDARD
    input_summary: dict[str, Any] = field(default_factory=dict)
    cancel_event: threading.Event = field(default_factory=threading.Event, repr=False)

    def summary_dict(self) -> dict[str, Any]:
        top_score = 0
        top_email = ""
        if self.single_report is not None:
            top_email = self.single_report.email
            top_score = 0
        elif self.report and self.report.assessments:
            top_score = self.report.assessments[0].score
            top_email = self.report.assessments[0].email
        return {
            "scan_id": self.scan_id,
            "mode": self.mode,
            "label": self.label,
            "created_at": self.created_at,
            "finished_at": self.finished_at,
            "status": self.status,
            "stage": self.stage,
            "progress": self.progress,
            "error_message": self.error_message,
            "counters": dict(self.counters),
            "top_score": top_score,
            "top_email": top_email,
            "input_summary": dict(self.input_summary),
        }

    def full_dict(self) -> dict[str, Any]:
        data = self.summary_dict()
        data["logs"] = list(self.logs)
        if self.single_report is not None:
            data["result"] = self.single_report.to_dict()
            data["pivots"] = [p.get("value", "") for p in self.single_report.discovered_pivots]
        elif self.report is not None:
            data["result"] = json.loads(format_leaks_result(self.report, OutputFormat.JSON))
        else:
            data["result"] = None
        return data


def _extract_pivots(report: LeaksReport) -> list[str]:
    pivots: dict[str, None] = {}
    if report.identity_summary:
        for p in report.identity_summary.get("discovered_pivots") or []:
            if p:
                pivots.setdefault(str(p), None)
    if report.free_api_results:
        for p in report.free_api_results.get("discovered_pivots") or []:
            if p:
                pivots.setdefault(str(p), None)
    for item in report.assessments:
        if item.user_scanner:
            for p in item.user_scanner.get("discovered_pivots") or []:
                if p:
                    pivots.setdefault(str(p), None)
    return list(pivots.keys())[:50]


def _default_pipeline_runner(
    gen_input: GenerationInput,
    options: dict[str, Any],
    cancel_event: threading.Event,
    emit: Callable[[str, int, str, str], None],
) -> tuple[GenerationResult, LeaksReport, bool]:
    """Wykonuje standardowy potok namesur z raportowaniem etapów (bez duplikacji logiki)."""
    emit("Generowanie", 8, "info", "Generowanie i walidacja permutacji e-mail...")
    gen_res = generate_emails(gen_input)
    aborted = False

    any_network = any(
        options[k]
        for k in (
            "enable_ghunt",
            "enable_leaks",
            "enable_user_scanner",
            "enable_maigret",
            "enable_identity",
            "enable_free_apis",
        )
    )
    if not any_network:
        emit("Zakończono", 100, "info", f"Tryb offline: wygenerowano {len(gen_res.emails)} unikalnych adresów.")
        return gen_res, _build_offline_report(gen_res, gen_input), False

    if cancel_event.is_set():
        emit("Anulowano", 100, "warning", "Przerwano przed uruchomieniem modułów sieciowych.")
        return gen_res, _build_offline_report(gen_res, gen_input), True

    # Podział postępu dynamicznie wg aktywnych modułów
    steps: list[str] = []
    if options["enable_ghunt"]:
        steps.append("ghunt")
    if options["enable_leaks"]:
        steps.append("leaks")
    if options["enable_user_scanner"]:
        steps.append("user_scanner")
    if options["enable_maigret"]:
        steps.append("maigret")
    if options["enable_identity"]:
        steps.append("identity")
    if options["enable_free_apis"]:
        steps.append("free_apis")

    span = 84.0 / max(1, len(steps))
    cursor = 12.0
    ghunt_entries: list[dict[str, Any]] | None = None
    report: LeaksReport | None = None
    profile_spec = SCAN_PROFILES[options["scan_profile"]]
    proxy_url = options["proxy_url"]

    # 1. GHUNT-Masscan
    if options["enable_ghunt"] and not cancel_event.is_set():
        emit("GHUNT-Masscan", int(cursor), "info", "Sprawdzanie kont Google (bez Google Maps)...")
        try:
            from namesur.ghunt_adapter import (
                GHuntIntegrationError,
                GHuntNotInstalledError,
                GHuntOptions,
                filter_emails_for_ghunt,
                run_ghunt_scan,
            )

            selected, _skipped = filter_emails_for_ghunt(gen_res.emails, scope=options["ghunt_scope"])
            if not selected:
                emit("GHUNT-Masscan", int(cursor + span), "warning", "Brak adresów pasujących do zakresu GHunt.")
            else:
                gh_opts = GHuntOptions(
                    scope=options["ghunt_scope"],
                    delay=options["ghunt_delay"],
                    timeout=options["ghunt_timeout"],
                    only_existing=False,
                )
                gh_res = run_ghunt_scan(gen_res.emails, gh_opts, stream_output=False)
                ghunt_entries = gh_res.results
                if gh_res.error_message:
                    emit("GHUNT-Masscan", int(cursor + span), "warning", gh_res.error_message)
                else:
                    exists_cnt = sum(1 for r in gh_res.results if r.get("status") == "EXISTS")
                    emit("GHUNT-Masscan", int(cursor + span), "info", f"Zakończono GHunt (EXISTS: {exists_cnt}/{len(gh_res.results)}).")
        except (GHuntNotInstalledError, GHuntIntegrationError) as exc:
            emit("GHUNT-Masscan", int(cursor + span), "error", f"GHunt niedostępny: {exc}")
        cursor += span

    # 2. Wycieki (--leaks)
    if options["enable_leaks"] and not cancel_event.is_set():
        emit("Wycieki", int(cursor), "info", "Uruchamiam --leaks (LeakCheck, XposedOrNot, Hudson Rock v2, HIBP)...")
        try:
            providers = parse_providers_arg(options["leaks_providers"])
            leak_opts = LeakOptions(
                providers=providers,
                use_hash_leakcheck=options["leaks_use_hash"],
                deep_limit=options["leaks_deep_limit"],
                timeout=options["leaks_timeout"],
                use_cache=options["use_cache"],
                email_limit=profile_spec.leaks_email_limit,
                xon_check_limit=profile_spec.xon_check_limit,
                proxy_url=proxy_url,
                birth_years=extract_birth_years(gen_input.numbers),
                user_keywords=gen_input.keywords,
                user_first_names=gen_input.first_names,
                user_usernames=gen_input.usernames,
                custom_domains=gen_input.domains,
                has_numbers_input=bool(gen_input.numbers),
            )
            report = run_leak_pipeline(gen_res.emails, leak_opts, ghunt_results=ghunt_entries)
            hit_cnt = sum(1 for a in report.assessments if a.breaches or a.infostealer.get("email_hit"))
            emit("Wycieki", int(cursor + span), "info", f"Zakończono --leaks (trafienia: {hit_cnt}).")
        except Exception as exc:
            emit("Wycieki", int(cursor + span), "error", f"Błąd --leaks: {exc}")
        cursor += span

    # 3. User Scanner (--user-scanner)
    if options["enable_user_scanner"] and not cancel_event.is_set():
        emit("User Scanner", int(cursor), "info", "Weryfikacja czołówki adresów przez user-scanner (email-only)...")
        try:
            from namesur.user_scanner_adapter import (
                UserScannerOptions,
                apply_user_scanner_to_assessments,
                merge_user_scanner_metadata,
                run_user_scanner_scan,
            )

            report = _ensure_report(report, gen_res, ghunt_entries)
            user_tokens = tuple(gen_input.keywords) + tuple(gen_input.first_names) + tuple(gen_input.last_names)
            us_opts = UserScannerOptions(
                limit=options["user_scanner_limit"],
                categories=options["user_scanner_categories"],
                modules=options["user_scanner_modules"],
                delay=options["user_scanner_delay"],
                concurrency=options["user_scanner_concurrency"],
                request_timeout=options["user_scanner_timeout"],
                cross_scan=options["user_scanner_cross_scan"],
                use_cache=options["use_cache"],
                user_tokens=user_tokens,
                proxy_url=proxy_url,
            )
            us_rep = run_user_scanner_scan([a.email for a in report.assessments], us_opts)
            apply_user_scanner_to_assessments(
                report.assessments,
                us_rep,
                user_tokens=user_tokens,
                has_user_keyword=bool(gen_input.keywords),
            )
            merge_user_scanner_metadata(report, us_rep)
            emit("User Scanner", int(cursor + span), "info", f"Zakończono user-scanner (status: {us_rep.status}).")
        except Exception as exc:
            emit("User Scanner", int(cursor + span), "error", f"Błąd user-scanner: {exc}")
        cursor += span

    # 4. Maigret (--maigret)
    if options["enable_maigret"] and not cancel_event.is_set():
        emit("Maigret", int(cursor), "info", "Sprawdzanie username'ów w maigret (pomocnicze poszlaki)...")
        try:
            from namesur.maigret_adapter import (
                MaigretOptions,
                apply_maigret_to_assessments,
                merge_maigret_into_report,
                run_maigret_scan,
            )

            report = _ensure_report(report, gen_res, ghunt_entries)
            mg_opts = MaigretOptions(
                top_sites=options["maigret_top_sites"],
                request_timeout=options["maigret_timeout"],
                save_raw=options["maigret_save_raw"],
                use_cache=options["use_cache"],
                proxy_url=proxy_url,
                first_names=gen_input.first_names,
                last_names=gen_input.last_names,
                keywords=gen_input.keywords,
                birth_years=extract_birth_years(gen_input.numbers),
            )
            mg_rep = run_maigret_scan(gen_input.usernames, mg_opts)
            apply_maigret_to_assessments(report.assessments, mg_rep)
            merge_maigret_into_report(report, mg_rep)
            report.maigret = mg_rep.to_dict()
            emit("Maigret", int(cursor + span), "info", f"Zakończono maigret (status: {mg_rep.status}).")
        except Exception as exc:
            emit("Maigret", int(cursor + span), "error", f"Błąd maigret: {exc}")
        cursor += span

    # 5. Tożsamość (--identity)
    if options["enable_identity"] and not cancel_event.is_set():
        emit("Tożsamość", int(cursor), "info", "Korelacja tożsamości (Gravatar, OpenPGP, HKP, GitLab, GitHub, Keybase)...")
        try:
            from namesur.identity.pipeline import (
                IdentityOptions,
                apply_identity_to_assessments,
                merge_identity_into_report,
                parse_identity_providers_arg,
                run_identity_pipeline,
            )

            report = _ensure_report(report, gen_res, ghunt_entries)
            id_opts = IdentityOptions(
                providers=parse_identity_providers_arg(options["identity_providers"]),
                email_limit=options["identity_email_limit"],
                gitlab_email_limit=profile_spec.gitlab_email_limit,
                timeout=options["identity_timeout"],
                github_events=options["identity_github_events"],
                use_cache=options["use_cache"],
                proxy_url=proxy_url,
                first_names=gen_input.first_names,
                last_names=gen_input.last_names,
                usernames=gen_input.usernames,
                keywords=gen_input.keywords,
                birth_years=extract_birth_years(gen_input.numbers),
                custom_domains=gen_input.domains,
            )
            id_rep = run_identity_pipeline(report.assessments, id_opts)
            apply_identity_to_assessments(report.assessments, id_rep, id_opts)
            merge_identity_into_report(report, id_rep)
            emit("Tożsamość", int(cursor + span), "info", "Zakończono korelację tożsamości (--identity).")
        except Exception as exc:
            emit("Tożsamość", int(cursor + span), "error", f"Błąd --identity: {exc}")
        cursor += span

    # 6. Darmowe klucze API (--need-api-free)
    if options["enable_free_apis"] and not cancel_event.is_set():
        emit("API z kluczem", int(cursor), "info", "Uruchamiam --need-api-free (aktywne usługi z kluczami)...")
        try:
            report = _ensure_report(report, gen_res, ghunt_entries)
            key_store = load_api_keys(keys_file=options["keys_file"])
            selected_free = parse_free_api_providers_arg(options["free_api_providers"])
            active = [s for s in key_store.configured_services() if s.id in selected_free]
            if not active:
                emit("API z kluczem", int(cursor + span), "warning", "Brak skonfigurowanych kluczy API — etap pominięty.")
            else:
                free_opts = FreeApiOptions(
                    providers=selected_free,
                    scan_profile=options["scan_profile"],
                    timeout=12.0,
                    use_cache=options["use_cache"],
                    skip_one_time_credits=options["skip_one_time_credits"],
                    proxy_url=proxy_url,
                    first_names=gen_input.first_names,
                    last_names=gen_input.last_names,
                    usernames=gen_input.usernames,
                    keywords=gen_input.keywords,
                    birth_years=extract_birth_years(gen_input.numbers),
                    custom_domains=gen_input.domains,
                )
                free_rep = run_free_api_pipeline(report.assessments, key_store, free_opts)
                apply_free_apis_to_assessments(
                    report.assessments,
                    free_rep,
                    birth_years=extract_birth_years(gen_input.numbers),
                )
                merge_free_apis_into_report(report, free_rep)
                emit(
                    "API z kluczem",
                    int(cursor + span),
                    "info",
                    f"Zakończono --need-api-free (aktywne: {len(free_rep.active_services)}/33).",
                )
        except Exception as exc:
            emit("API z kluczem", int(cursor + span), "error", f"Błąd --need-api-free: {exc}")

    report = _ensure_report(report, gen_res, ghunt_entries)
    if cancel_event.is_set():
        aborted = True
        report.aborted = True
        emit("Anulowano", 100, "warning", "Skan zatrzymany przez użytkownika — zachowano częściowe wyniki.")
    else:
        emit("Ranking", 96, "info", "Porządkowanie końcowego rankingu kandydatów...")
        report.assessments.sort(key=lambda a: (-a.score, a.email))
        emit("Zakończono", 100, "info", f"Skan zakończony ({len(report.assessments)} kandydatów).")

    return gen_res, report, aborted


class ScanManager:
    """Wątkowo bezpieczny menadżer pojedynczego aktywnego skanu + historii + SSE."""

    def __init__(
        self,
        sessions_dir: Path | str | None = None,
        runner: Callable[..., tuple[GenerationResult, LeaksReport, bool]] | None = None,
        single_runner: Callable[..., SingleEmailReport] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, ScanJob] = {}
        self._order: list[str] = []
        self._active_scan_id: str | None = None
        self._subscribers: dict[str, list[queue.Queue[dict[str, Any]]]] = {}
        self._runner = runner or _default_pipeline_runner
        self._single_runner = single_runner or run_single_email_pipeline
        self._sessions_dir = Path(sessions_dir) if sessions_dir is not None else DEFAULT_WEB_SESSIONS_DIR
        self._load_recent_sessions()

    def _load_recent_sessions(self) -> None:
        if not self._sessions_dir.is_dir():
            return
        files = sorted(self._sessions_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        for fp in files[:MAX_SAVED_SESSIONS]:
            try:
                raw = json.loads(fp.read_text(encoding="utf-8"))
                sid = str(raw.get("scan_id") or fp.stem)
                if sid in self._jobs:
                    continue
                job = ScanJob(
                    scan_id=sid,
                    mode=str(raw.get("mode") or "v1"),
                    label=str(raw.get("label") or sid),
                    created_at=str(raw.get("created_at") or ""),
                    finished_at=raw.get("finished_at"),
                    status=str(raw.get("status") or "completed"),
                    stage=str(raw.get("stage") or "Zakończono"),
                    progress=int(raw.get("progress") or 100),
                    error_message=str(raw.get("error_message") or ""),
                    counters=dict(raw.get("counters") or {}),
                    logs=list(raw.get("logs") or [])[-100:],
                    input_summary=dict(raw.get("input_summary") or {}),
                )
                # Zachowujemy gotowy JSON na dysku (do odczytu/eksportu po restarcie)
                self._jobs[sid] = job
                self._order.append(sid)
            except Exception:
                continue

    def _persist_session(self, job: ScanJob) -> None:
        try:
            self._sessions_dir.mkdir(parents=True, exist_ok=True)
            out_path = self._sessions_dir / f"{job.scan_id}.json"
            data = job.full_dict()
            out_path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        except OSError:
            pass

    def _broadcast(self, scan_id: str, event: dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subscribers.get(scan_id, ()))
        for q in subs:
            try:
                q.put_nowait(event)
            except queue.Full:
                pass

    def subscribe(self, scan_id: str) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=256)
        with self._lock:
            self._subscribers.setdefault(scan_id, []).append(q)
        return q

    def unsubscribe(self, scan_id: str, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            lst = self._subscribers.get(scan_id)
            if lst and q in lst:
                lst.remove(q)

    def start_scan(self, payload: dict[str, Any]) -> ScanJob:
        mode = str(payload.get("mode") or "v1").strip().lower()
        if mode == "single_email":
            return self._start_single_email_scan(payload)
        gen_input, options = parse_scan_payload(payload)
        label_parts = [
            " ".join(gen_input.first_names),
            " ".join(gen_input.last_names),
            ",".join(gen_input.usernames[:2]),
        ]
        label = " ".join(p for p in label_parts if p).strip() or "Skan"
        scan_id = f"{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"

        with self._lock:
            if self._active_scan_id is not None:
                active = self._jobs.get(self._active_scan_id)
                if active and active.status in {"queued", "running"}:
                    raise ScanConflictError(
                        f"Inny skan ({active.scan_id}) jest już w toku. Zatrzymaj go lub poczekaj na zakończenie."
                    )
            job = ScanJob(
                scan_id=scan_id,
                label=label,
                created_at=_utc_now_iso(),
                status="running",
                stage="Inicjalizacja",
                progress=2,
                gen_depth=gen_input.depth,
                input_summary={
                    "first_names": list(gen_input.first_names),
                    "last_names": list(gen_input.last_names),
                    "usernames": list(gen_input.usernames),
                    "domains_count": len(gen_input.domains),
                    "depth": gen_input.depth.value,
                    "scan_profile": options["scan_profile"],
                },
            )
            self._jobs[scan_id] = job
            self._order.insert(0, scan_id)
            self._active_scan_id = scan_id

        thread = threading.Thread(
            target=self._run_worker,
            args=(job, gen_input, options),
            daemon=True,
            name=f"namesur-scan-{scan_id}",
        )
        thread.start()
        return job

    def _start_single_email_scan(self, payload: dict[str, Any]) -> ScanJob:
        opts = parse_single_email_payload(payload)
        scan_id = f"v2_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        with self._lock:
            if self._active_scan_id is not None:
                active = self._jobs.get(self._active_scan_id)
                if active and active.status in {"queued", "running"}:
                    raise ScanConflictError(
                        f"Inny skan ({active.scan_id}) jest już w toku. Zatrzymaj go lub poczekaj na zakończenie."
                    )
            job = ScanJob(
                scan_id=scan_id,
                mode="single_email",
                label=opts.email,
                created_at=_utc_now_iso(),
                status="running",
                stage="Analiza lokalna",
                progress=2,
                input_summary={"mode": "single_email", "email": opts.email},
            )
            self._jobs[scan_id] = job
            self._order.insert(0, scan_id)
            self._active_scan_id = scan_id

        thread = threading.Thread(
            target=self._run_single_worker,
            args=(job, opts),
            daemon=True,
            name=f"namesur-v2-{scan_id}",
        )
        thread.start()
        return job

    def _run_single_worker(self, job: ScanJob, opts: SingleEmailOptions) -> None:
        def emit(stage: str, progress: int, level: str, message: str) -> None:
            entry = {"ts": datetime.now().strftime("%H:%M:%S"), "level": level, "stage": stage, "message": message}
            with self._lock:
                job.stage = stage
                job.progress = max(0, min(100, progress))
                job.logs.append(entry)
                if len(job.logs) > MAX_STORED_LOGS:
                    job.logs = job.logs[-MAX_STORED_LOGS:]
                if level == "warning":
                    job.counters["warnings"] = job.counters.get("warnings", 0) + 1
                elif level == "error":
                    job.counters["errors"] = job.counters.get("errors", 0) + 1
            self._broadcast(
                job.scan_id,
                {
                    "type": "progress",
                    "scan_id": job.scan_id,
                    "status": job.status,
                    "stage": stage,
                    "progress": job.progress,
                    "log": entry,
                    "counters": dict(job.counters),
                },
            )

        try:
            rep = self._single_runner(opts, cancel_event=job.cancel_event, on_event=emit)
            with self._lock:
                job.single_report = rep
                job.counters["generated"] = 1
                job.counters["unique"] = 1
                job.counters["signals"] = len(rep.breach_timeline) + len(rep.registrations.get("registered_sites") or [])
                job.status = "cancelled" if (rep.aborted or job.cancel_event.is_set()) else "completed"
                job.progress = 100
                job.stage = "Anulowano" if job.status == "cancelled" else "Zakończono"
                job.finished_at = _utc_now_iso()
                if self._active_scan_id == job.scan_id:
                    self._active_scan_id = None
            self._persist_session(job)
            self._broadcast(
                job.scan_id,
                {
                    "type": "done",
                    "scan_id": job.scan_id,
                    "status": job.status,
                    "stage": job.stage,
                    "progress": 100,
                    "counters": dict(job.counters),
                },
            )
        except Exception as exc:
            with self._lock:
                job.status = "error"
                job.stage = "Błąd"
                job.error_message = str(exc)
                job.finished_at = _utc_now_iso()
                job.counters["errors"] = job.counters.get("errors", 0) + 1
                if self._active_scan_id == job.scan_id:
                    self._active_scan_id = None
            emit("Błąd", job.progress, "error", f"Nieoczekiwany błąd skanu v2: {exc}")
            self._broadcast(
                job.scan_id,
                {
                    "type": "done",
                    "scan_id": job.scan_id,
                    "status": "error",
                    "stage": "Błąd",
                    "progress": job.progress,
                    "error_message": str(exc),
                    "counters": dict(job.counters),
                },
            )

    def _run_worker(self, job: ScanJob, gen_input: GenerationInput, options: dict[str, Any]) -> None:
        def emit(stage: str, progress: int, level: str, message: str) -> None:
            entry = {"ts": datetime.now().strftime("%H:%M:%S"), "level": level, "stage": stage, "message": message}
            with self._lock:
                job.stage = stage
                job.progress = max(0, min(100, progress))
                job.logs.append(entry)
                if len(job.logs) > MAX_STORED_LOGS:
                    job.logs = job.logs[-MAX_STORED_LOGS:]
                if level == "warning":
                    job.counters["warnings"] = job.counters.get("warnings", 0) + 1
                elif level == "error":
                    job.counters["errors"] = job.counters.get("errors", 0) + 1
            self._broadcast(
                job.scan_id,
                {
                    "type": "progress",
                    "scan_id": job.scan_id,
                    "status": job.status,
                    "stage": stage,
                    "progress": job.progress,
                    "log": entry,
                    "counters": dict(job.counters),
                },
            )

        try:
            gen_res, report, aborted = self._runner(gen_input, options, job.cancel_event, emit)
            signals = sum(
                1
                for a in report.assessments
                if (
                    a.breaches
                    or a.infostealer.get("email_hit")
                    or (a.ghunt_summary and a.ghunt_summary.get("exists"))
                    or (a.user_scanner and a.user_scanner.get("registered_count", 0) > 0)
                    or (a.identity and a.identity.get("score_delta", 0) > 0)
                    or (a.free_apis and a.free_apis.get("sources_hit"))
                )
            )
            with self._lock:
                job.gen_result = gen_res
                job.report = report
                job.counters["generated"] = gen_res.total_raw
                job.counters["unique"] = len(report.assessments)
                job.counters["signals"] = signals
                job.status = "cancelled" if (aborted or job.cancel_event.is_set()) else "completed"
                job.progress = 100
                job.stage = "Anulowano" if job.status == "cancelled" else "Zakończono"
                job.finished_at = _utc_now_iso()
                if self._active_scan_id == job.scan_id:
                    self._active_scan_id = None
            self._persist_session(job)
            self._broadcast(
                job.scan_id,
                {
                    "type": "done",
                    "scan_id": job.scan_id,
                    "status": job.status,
                    "stage": job.stage,
                    "progress": 100,
                    "counters": dict(job.counters),
                },
            )
        except Exception as exc:
            with self._lock:
                job.status = "error"
                job.stage = "Błąd"
                job.error_message = str(exc)
                job.finished_at = _utc_now_iso()
                job.counters["errors"] = job.counters.get("errors", 0) + 1
                if self._active_scan_id == job.scan_id:
                    self._active_scan_id = None
            emit("Błąd", job.progress, "error", f"Nieoczekiwany błąd skanu: {exc}")
            self._broadcast(
                job.scan_id,
                {
                    "type": "done",
                    "scan_id": job.scan_id,
                    "status": "error",
                    "stage": "Błąd",
                    "progress": job.progress,
                    "error_message": str(exc),
                    "counters": dict(job.counters),
                },
            )

    def cancel_scan(self, scan_id: str) -> ScanJob:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                raise ScanNotFoundError(scan_id)
            job.cancel_event.set()
            if job.status in {"queued", "running"}:
                job.stage = "Zatrzymywanie..."
        self._broadcast(
            scan_id,
            {"type": "progress", "scan_id": scan_id, "status": "running", "stage": "Zatrzymywanie...", "progress": job.progress},
        )
        return job

    def cancel_active(self) -> None:
        with self._lock:
            sid = self._active_scan_id
        if sid:
            try:
                self.cancel_scan(sid)
            except ScanNotFoundError:
                pass

    def list_scans(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._jobs[sid].summary_dict() for sid in self._order if sid in self._jobs]

    def get_scan(self, scan_id: str) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                raise ScanNotFoundError(scan_id)
            if job.single_report is not None:
                return job.full_dict()
            if job.report is not None:
                data = job.full_dict()
                data["pivots"] = _extract_pivots(job.report)
                return data
        # Fallback: odczyt zapisanej sesji z dysku
        disk_path = self._sessions_dir / f"{scan_id}.json"
        if disk_path.is_file():
            try:
                raw = json.loads(disk_path.read_text(encoding="utf-8"))
                return raw
            except Exception:
                pass
        return job.full_dict()

    def export_scan(self, scan_id: str, fmt: str) -> tuple[str, str, str]:
        """Zwraca `(content, mime_type, filename)` dla `json`/`csv`/`txt`/`html`."""
        fmt_l = fmt.strip().lower()
        if fmt_l not in {"json", "csv", "txt", "html"}:
            raise ValueError("Dozwolone formaty eksportu: json, csv, txt, html.")
        out_fmt = OutputFormat(fmt_l)

        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                raise ScanNotFoundError(scan_id)
            single_rep = job.single_report
            report = job.report
            gen_res = job.gen_result
            depth = job.gen_depth

        if single_rep is not None:
            content = format_single_email_result(single_rep, out_fmt)
        elif report is not None:
            content = format_leaks_result(report, out_fmt)
        elif gen_res is not None:
            content = format_result(gen_res, out_fmt, depth=depth)
        else:
            disk_path = self._sessions_dir / f"{scan_id}.json"
            if not disk_path.is_file():
                raise ValueError("Ten skan nie zawiera jeszcze wyników do eksportu.")
            raw = json.loads(disk_path.read_text(encoding="utf-8"))
            if out_fmt == OutputFormat.JSON:
                content = json.dumps(raw.get("result") or {}, ensure_ascii=False, indent=2) + "\n"
            elif out_fmt == OutputFormat.TXT:
                rows = (raw.get("result") or {}).get("results") or []
                content = "\n".join(str(r.get("email") or "") for r in rows if r.get("email")) + "\n"
            elif out_fmt == OutputFormat.HTML:
                from namesur.html_report import render_generation_html
                from namesur.models import EmailResult

                rows = (raw.get("result") or {}).get("results") or []
                gen_fallback = GenerationResult(
                    emails=[
                        EmailResult(
                            email=str(r.get("email") or ""),
                            local_part=str(r.get("local_part") or ""),
                            domain=str(r.get("domain") or ""),
                            pattern=str(r.get("pattern") or ""),
                            score=int(r.get("score") or 0),
                        )
                        for r in rows
                        if r.get("email")
                    ],
                    total_raw=len(rows),
                    total_valid_unique=len(rows),
                    truncated=False,
                )
                content = render_generation_html(gen_fallback)
            else:
                import csv
                import io

                buf = io.StringIO()
                w = csv.writer(buf, lineterminator="\n")
                w.writerow(["email", "score", "confidence", "pattern"])
                for r in (raw.get("result") or {}).get("results") or []:
                    w.writerow([r.get("email", ""), r.get("score", 0), r.get("confidence", ""), r.get("pattern", "")])
                content = buf.getvalue()

        mime = {
            "json": "application/json; charset=utf-8",
            "csv": "text/csv; charset=utf-8",
            "txt": "text/plain; charset=utf-8",
            "html": "text/html; charset=utf-8",
        }[fmt_l]
        return content, mime, f"namesur_{scan_id}.{fmt_l}"
