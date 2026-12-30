"""4-etapowy potok dla 33 opcjonalnych integracji `--need-api-free`, scoring i raport."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from namesur.domains import ALL_PUBLIC_EMAIL_DOMAINS
from namesur.free_apis.cache import FreeApiCache
from namesur.free_apis.http_client import FreeApiHttpClient
from namesur.free_apis.keys import KeyStore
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
from namesur.free_apis.registry import API_REGISTRY, ALL_FREE_API_IDS, ApiServiceSpec
from namesur.leaks.models import CandidateAssessment, LeaksReport
from namesur.proxy import build_urllib_opener


def _confidence_label(score: int, has_any_signal: bool) -> str:
    if has_any_signal and score >= 70:
        return "wysokie"
    if has_any_signal and score >= 45:
        return "średnie"
    if has_any_signal:
        return "niskie"
    return "brak_sygnałów"

_YEAR_RE = re.compile(r"\b(19\d{2}|20\d{2})\b")
_NIP_SEARCH_RE = re.compile(r"\b\d{10}\b")
_REGON_SEARCH_RE = re.compile(r"\b(?:\d{9}|\d{14})\b")

# Progi per profil skanu chroniące małe i jednorazowe pule
_PROFILE_CAPS: dict[str, dict[str, int]] = {
    "low": {
        "email_reputation": 3,
        "email_verify": 2,
        "breachdirectory": 1,
        "leak_lookup": 1,
        "intelx": 1,
        "enzoic": 3,
        "gravatar": 5,
        "serp_queries": 1,
        "b2b_domains": 1,
        "rocketreach": 0,
        "pdl": 1,
    },
    "medium": {
        "email_reputation": 8,
        "email_verify": 5,
        "breachdirectory": 2,
        "leak_lookup": 3,
        "intelx": 2,
        "enzoic": 8,
        "gravatar": 15,
        "serp_queries": 2,
        "b2b_domains": 2,
        "rocketreach": 1,
        "pdl": 3,
    },
    "high": {
        "email_reputation": 15,
        "email_verify": 10,
        "breachdirectory": 2,
        "leak_lookup": 5,
        "intelx": 4,
        "enzoic": 15,
        "gravatar": 30,
        "serp_queries": 3,
        "b2b_domains": 3,
        "rocketreach": 1,
        "pdl": 5,
    },
    "max": {
        "email_reputation": 25,
        "email_verify": 15,
        "breachdirectory": 2,
        "leak_lookup": 8,
        "intelx": 6,
        "enzoic": 25,
        "gravatar": 60,
        "serp_queries": 4,
        "b2b_domains": 5,
        "rocketreach": 1,
        "pdl": 8,
    },
}


def parse_free_api_providers_arg(raw: str | None) -> frozenset[str]:
    """Parsuje `--need-api-free-providers` i waliduje nazwy względem `API_REGISTRY`."""
    if not raw or not raw.strip():
        return frozenset(ALL_FREE_API_IDS)
    items = [item.strip().lower() for item in raw.split(",") if item.strip()]
    unknown = [item for item in items if item not in API_REGISTRY]
    if unknown:
        valid = ", ".join(ALL_FREE_API_IDS)
        raise ValueError(
            f"Nieznane usługi w --need-api-free-providers: {', '.join(unknown)}. "
            f"Dostępne: {valid}."
        )
    return frozenset(items)


@dataclass(frozen=True)
class FreeApiOptions:
    """Opcje przebiegu warstwy `--need-api-free`."""

    providers: frozenset[str] = field(default_factory=lambda: frozenset(ALL_FREE_API_IDS))
    scan_profile: str = "medium"
    timeout: float = 12.0
    use_cache: bool = True
    cache_path: Path | None = None
    skip_one_time_credits: bool = False
    proxy_url: str | None = None
    first_names: tuple[str, ...] = ()
    last_names: tuple[str, ...] = ()
    usernames: tuple[str, ...] = ()
    keywords: tuple[str, ...] = ()
    birth_years: tuple[int, ...] = ()
    custom_domains: tuple[str, ...] = ()


@dataclass
class FreeApiReport:
    """Ustrukturyzowany wynik potoku `--need-api-free` (zero sekretów!)."""

    active_services: list[str] = field(default_factory=list)
    missing_services: list[str] = field(default_factory=list)
    service_statuses: dict[str, str] = field(default_factory=dict)
    credits_used: dict[str, float] = field(default_factory=dict)
    one_time_credits_used: dict[str, float] = field(default_factory=dict)
    per_email: dict[str, dict[str, Any]] = field(default_factory=dict)
    found_public_emails: list[str] = field(default_factory=list)
    b2b_found_emails: list[str] = field(default_factory=list)
    company_context: dict[str, Any] = field(default_factory=dict)
    discovery: dict[str, Any] = field(default_factory=dict)
    discovered_pivots: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    aborted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "active_services": self.active_services,
            "missing_services": self.missing_services,
            "service_statuses": self.service_statuses,
            "credits_used": self.credits_used,
            "one_time_credits_used": self.one_time_credits_used,
            "found_public_emails": self.found_public_emails,
            "b2b_found_emails": self.b2b_found_emails,
            "company_context": self.company_context,
            "discovery": self.discovery,
            "discovered_pivots": self.discovered_pivots,
            "warnings": self.warnings,
            "aborted": self.aborted,
        }


def _extract_identifiers(keywords: tuple[str, ...]) -> tuple[str, str]:
    """Wyciąga opcjonalny NIP (10 cyfr) lub REGON (9/14 cyfr) ze słów kluczowych."""
    nip = ""
    regon = ""
    for kw in keywords:
        digits = re.sub(r"\D", "", kw)
        if not nip and _NIP_SEARCH_RE.fullmatch(digits):
            nip = digits
        elif not regon and _REGON_SEARCH_RE.fullmatch(digits):
            regon = digits
    return nip, regon


def _corporate_domains(domains: tuple[str, ...]) -> list[str]:
    out: dict[str, None] = {}
    for d in domains:
        low = d.strip().lower()
        if low and low not in ALL_PUBLIC_EMAIL_DOMAINS:
            out.setdefault(low, None)
    return list(out.keys())


def _is_enabled(
    spec_id: str,
    keys: KeyStore,
    options: FreeApiOptions,
    report: FreeApiReport,
) -> bool:
    if spec_id not in options.providers:
        report.service_statuses[spec_id] = "disabled"
        return False
    spec: ApiServiceSpec = API_REGISTRY[spec_id]
    if not keys.has_service(spec):
        report.service_statuses[spec_id] = "missing_key"
        return False
    if options.skip_one_time_credits and spec.quota_type == "one_time_starter":
        report.service_statuses[spec_id] = "skipped_one_time"
        return False
    return True


def _track_result(report: FreeApiReport, spec_id: str, res: dict[str, Any]) -> None:
    status = str(res.get("status") or "error")
    used = float(res.get("credits_used") or 0.0)
    if used > 0:
        report.credits_used[spec_id] = report.credits_used.get(spec_id, 0.0) + used
        if API_REGISTRY[spec_id].quota_type == "one_time_starter":
            report.one_time_credits_used[spec_id] = report.one_time_credits_used.get(spec_id, 0.0) + used

    prev = report.service_statuses.get(spec_id)
    # Priorytet statusów informacyjnych w podsumowaniu
    if prev != "hit":
        report.service_statuses[spec_id] = status
    if status in {"auth_error", "rate_limited", "quota_exhausted", "plan_restricted"} and res.get("error"):
        msg = f"{spec_id}: {res['error']}"
        if msg not in report.warnings:
            report.warnings.append(msg)


def _ensure_email_bucket(report: FreeApiReport, email: str) -> dict[str, Any]:
    return report.per_email.setdefault(
        email.lower(),
        {
            "sources_hit": [],
            "dorking_hit": False,
            "b2b_finder_hit": False,
            "deliverability_status": "",
            "catch_all": False,
            "pdl_exists": False,
            "emailrep_score": "",
            "gravatar_extended": {},
            "leak_hits": [],
            "intelx_records": 0,
            "details": {},
            "score_delta": 0,
        },
    )


def _add_hit(bucket: dict[str, Any], source: str) -> None:
    if source not in bucket["sources_hit"]:
        bucket["sources_hit"].append(source)


def run_free_api_pipeline(
    assessments: list[CandidateAssessment],
    keys: KeyStore,
    options: FreeApiOptions,
    *,
    http_client: FreeApiHttpClient | None = None,
    cache_override: FreeApiCache | None = None,
) -> FreeApiReport:
    """Wykonuje 4-etapowy potok `--need-api-free` z ochroną limitów i brakiem wycieków kluczy."""
    report = FreeApiReport()
    caps = _PROFILE_CAPS.get(options.scan_profile, _PROFILE_CAPS["medium"])

    for spec_id in ALL_FREE_API_IDS:
        if spec_id in options.providers:
            if keys.has_service(API_REGISTRY[spec_id]):
                report.active_services.append(spec_id)
            else:
                report.missing_services.append(spec_id)

    enabled = {sid for sid in ALL_FREE_API_IDS if _is_enabled(sid, keys, options, report)}
    if not enabled:
        return report

    owns_cache = cache_override is None
    cache = cache_override or FreeApiCache(options.cache_path)
    http = http_client or FreeApiHttpClient(
        timeout=options.timeout,
        opener=build_urllib_opener(options.proxy_url),
        secret_redactor=keys.redact_text,
    )

    first = options.first_names[0] if options.first_names else ""
    last = options.last_names[0] if options.last_names else ""
    full_name = " ".join(p for p in (first, last) if p).strip()
    corp_domains = _corporate_domains(options.custom_domains)
    nip, regon = _extract_identifiers(options.keywords)

    ordered_emails = [a.email.lower() for a in assessments]
    pivots: dict[str, None] = {}
    found_public: dict[str, None] = {}
    b2b_found: dict[str, None] = {}

    try:
        # ── Etap 1: Odkrywanie i kontekst (kod, SERP, infra, rejestry PL) ─────
        if "github" in enabled and (full_name or options.usernames):
            gh = GitHubPatClient(http, keys, cache, options.use_cache)
            gh_data: dict[str, Any] = {}
            if options.usernames:
                res = gh.fetch_user_graphql(options.usernames[0])
                _track_result(report, "github", res)
                gh_data["graphql"] = res
                prof = res.get("profile") or {}
                if isinstance(prof, dict):
                    if prof.get("email"):
                        found_public.setdefault(prof["email"], None)
                    for soc in prof.get("socials") or []:
                        if isinstance(soc, dict) and soc.get("url"):
                            pivots.setdefault(str(soc["url"]), None)
            if ordered_emails:
                q_parts = [f'"{full_name}"' if full_name else "", f'"{options.usernames[0]}"' if options.usernames else ""]
                query = " ".join(p for p in q_parts if p).strip()
                if query:
                    res = gh.search_code_emails(query)
                    _track_result(report, "github", res)
                    gh_data["code_search"] = res
                    for em in res.get("found_emails") or []:
                        found_public.setdefault(em, None)
            report.discovery["github"] = gh_data

        if "gitlab" in enabled and full_name:
            gl = GitLabPatClient(http, keys, cache, options.use_cache)
            res = gl.search_users(full_name)
            _track_result(report, "gitlab", res)
            report.discovery["gitlab"] = res
            for u in res.get("users") or []:
                if isinstance(u, dict) and u.get("public_email"):
                    found_public.setdefault(str(u["public_email"]), None)
                if isinstance(u, dict) and u.get("web_url"):
                    pivots.setdefault(str(u["web_url"]), None)

        if "stackexchange" in enabled and (full_name or options.usernames):
            se = StackExchangeClient(http, keys, cache, options.use_cache)
            term = full_name or options.usernames[0]
            res = se.search_users(term)
            _track_result(report, "stackexchange", res)
            report.discovery["stackexchange"] = res
            for u in res.get("users") or []:
                if isinstance(u, dict) and u.get("link"):
                    pivots.setdefault(str(u["link"]), None)

        serp_queries: list[str] = []
        if full_name:
            serp_queries.append(f'"{full_name}" email OR kontakt')
            if options.keywords:
                serp_queries.append(f'"{full_name}" "{options.keywords[0]}"')
        elif options.usernames:
            serp_queries.append(f'"{options.usernames[0]}"')
        serp_queries = serp_queries[: caps["serp_queries"]]

        for serp_id, serp_cls in (("tavily", TavilyClient), ("serpapi", SerpApiClient), ("serper", SerperClient)):
            if serp_id not in enabled or not serp_queries:
                continue
            client = serp_cls(http, keys, cache, options.use_cache)
            serp_hits: list[dict[str, Any]] = []
            for q in serp_queries:
                res = client.search(q)
                _track_result(report, serp_id, res)
                serp_hits.append(res)
                arts = res.get("artifacts") or {}
                for em in arts.get("emails") or []:
                    found_public.setdefault(str(em).lower(), None)
                for prof_url in arts.get("profiles") or []:
                    pivots.setdefault(str(prof_url), None)
                if res.get("status") in {"auth_error", "rate_limited", "quota_exhausted"}:
                    break
            report.discovery[serp_id] = serp_hits

        # Kontekst firmowy / domenowy (wyłącznie domeny niepubliczne!)
        for dom in corp_domains[: caps["b2b_domains"]]:
            ctx = report.company_context.setdefault(dom, {})
            if "whoisfreaks" in enabled:
                wf = WhoisFreaksClient(http, keys, cache, options.use_cache)
                res = wf.historical_whois(dom)
                _track_result(report, "whoisfreaks", res)
                ctx["whoisfreaks"] = res
                for em in res.get("emails") or []:
                    found_public.setdefault(str(em).lower(), None)
                if res.get("status") != "hit" and "whoisxml" in enabled:
                    wx = WhoisXMLClient(http, keys, cache, options.use_cache)
                    wx_res = wx.historical_whois(dom)
                    _track_result(report, "whoisxml", wx_res)
                    ctx["whoisxml"] = wx_res
                    for em in wx_res.get("emails") or []:
                        found_public.setdefault(str(em).lower(), None)
            elif "whoisxml" in enabled:
                wx = WhoisXMLClient(http, keys, cache, options.use_cache)
                wx_res = wx.historical_whois(dom)
                _track_result(report, "whoisxml", wx_res)
                ctx["whoisxml"] = wx_res
                for em in wx_res.get("emails") or []:
                    found_public.setdefault(str(em).lower(), None)

            if "securitytrails" in enabled:
                st = SecurityTrailsClient(http, keys, cache, options.use_cache)
                res = st.subdomains(dom)
                _track_result(report, "securitytrails", res)
                ctx["securitytrails"] = res

            if "shodan" in enabled:
                sh = ShodanClient(http, keys, cache, options.use_cache)
                res = sh.domain_info(dom)
                _track_result(report, "shodan", res)
                ctx["shodan"] = res

            if "virustotal" in enabled:
                vt = VirusTotalClient(http, keys, cache, options.use_cache)
                res = vt.domain_report(dom)
                _track_result(report, "virustotal", res)
                ctx["virustotal"] = res

            if "urlscan" in enabled:
                us = URLScanClient(http, keys, cache, options.use_cache)
                res = us.search_domain(dom)
                _track_result(report, "urlscan", res)
                ctx["urlscan"] = res

            if "ransomware_live" in enabled:
                rw = RansomwareLiveClient(http, keys, cache, options.use_cache)
                res = rw.check_domain(dom)
                _track_result(report, "ransomware_live", res)
                ctx["ransomware_live"] = res

        # Polskie rejestry gospodarcze (CEIDG v2 i GUS REGON BIR1.1)
        if "ceidg" in enabled and (nip or (first and last)):
            ceidg = CeidgClient(http, keys, cache, options.use_cache)
            res = ceidg.search(nip=nip, first_name=first, last_name=last)
            _track_result(report, "ceidg", res)
            report.company_context["ceidg"] = res
            for comp in res.get("companies") or []:
                if isinstance(comp, dict) and comp.get("email"):
                    found_public.setdefault(str(comp["email"]).lower(), None)

        if "gus_regon" in enabled and (nip or regon):
            gus = GusRegonClient(http, keys, cache, options.use_cache)
            res = gus.search_entity(nip=nip, regon=regon)
            _track_result(report, "gus_regon", res)
            report.company_context["gus_regon"] = res

        # ── Etap 2: B2B Finders (wyłącznie domeny firmowe!) ──────────────────
        if corp_domains and first and last:
            rr_used = 0
            for dom in corp_domains[: caps["b2b_domains"]]:
                if "hunter" in enabled:
                    hc = HunterClient(http, keys, cache, options.use_cache)
                    res = hc.find_email(dom, first, last)
                    _track_result(report, "hunter", res)
                    if res.get("email"):
                        b2b_found.setdefault(str(res["email"]).lower(), None)
                        bucket = _ensure_email_bucket(report, str(res["email"]))
                        bucket["b2b_finder_hit"] = True
                        _add_hit(bucket, "hunter")

                if "snov" in enabled:
                    sc = SnovClient(http, keys, cache, options.use_cache)
                    res = sc.find_email(dom, first, last)
                    _track_result(report, "snov", res)
                    for em in res.get("emails") or []:
                        b2b_found.setdefault(str(em).lower(), None)
                        bucket = _ensure_email_bucket(report, str(em))
                        bucket["b2b_finder_hit"] = True
                        _add_hit(bucket, "snov")

                if "tomba" in enabled:
                    tc = TombaClient(http, keys, cache, options.use_cache)
                    res = tc.find_email(dom, first, last)
                    _track_result(report, "tomba", res)
                    if res.get("email"):
                        b2b_found.setdefault(str(res["email"]).lower(), None)
                        bucket = _ensure_email_bucket(report, str(res["email"]))
                        bucket["b2b_finder_hit"] = True
                        _add_hit(bucket, "tomba")

                if "apollo" in enabled:
                    ac = ApolloClient(http, keys, cache, options.use_cache)
                    res = ac.match_person(first, last, dom)
                    _track_result(report, "apollo", res)
                    if res.get("email"):
                        b2b_found.setdefault(str(res["email"]).lower(), None)
                        bucket = _ensure_email_bucket(report, str(res["email"]))
                        bucket["b2b_finder_hit"] = True
                        _add_hit(bucket, "apollo")

                if "lusha" in enabled:
                    lc = LushaClient(http, keys, cache, options.use_cache)
                    res = lc.lookup(first, last, dom)
                    _track_result(report, "lusha", res)
                    for em in res.get("emails") or []:
                        b2b_found.setdefault(str(em).lower(), None)
                        bucket = _ensure_email_bucket(report, str(em))
                        bucket["b2b_finder_hit"] = True
                        _add_hit(bucket, "lusha")

                if "rocketreach" in enabled and rr_used < caps["rocketreach"]:
                    rrc = RocketReachClient(http, keys, cache, options.use_cache)
                    res = rrc.lookup(full_name, dom)
                    _track_result(report, "rocketreach", res)
                    rr_used += 1
                    for em in res.get("emails") or []:
                        b2b_found.setdefault(str(em).lower(), None)
                        bucket = _ensure_email_bucket(report, str(em))
                        bucket["b2b_finder_hit"] = True
                        _add_hit(bucket, "rocketreach")
        else:
            for b2b_id in ("hunter", "snov", "tomba", "apollo", "lusha", "rocketreach"):
                if b2b_id in enabled and report.service_statuses.get(b2b_id) is None:
                    report.service_statuses[b2b_id] = "skipped_public_domain" if not corp_domains else "skipped_missing_input"

        # ── Etap 3: Wycieki, reputacja i rozszerzony Gravatar ────────────────
        if "hudsonrock_v3" in enabled and ordered_emails:
            hr = HudsonRockV3Client(http, keys, cache, options.use_cache)
            hr_res = hr.search_emails(ordered_emails[: caps["email_reputation"]])
            _track_result(report, "hudsonrock_v3", hr_res)
            for em, info in (hr_res.get("hits") or {}).items():
                bucket = _ensure_email_bucket(report, em)
                _add_hit(bucket, "hudsonrock_v3")
                bucket["leak_hits"].append("hudsonrock_v3")
                bucket["details"]["hudsonrock_v3"] = info
            for dom in corp_domains[: caps["b2b_domains"]]:
                dom_res = hr.search_domain(dom)
                _track_result(report, "hudsonrock_v3", dom_res)
                report.company_context.setdefault(dom, {})["hudsonrock_v3"] = dom_res

        if "enzoic" in enabled:
            ez = EnzoicClient(http, keys, cache, options.use_cache)
            for em in ordered_emails[: caps["enzoic"]]:
                res = ez.check_email(em)
                _track_result(report, "enzoic", res)
                if res.get("status") == "hit":
                    bucket = _ensure_email_bucket(report, em)
                    _add_hit(bucket, "enzoic")
                    bucket["leak_hits"].extend(res.get("exposures") or [])
                if res.get("status") in {"auth_error", "rate_limited", "quota_exhausted"}:
                    break

        if "leak_lookup" in enabled:
            ll = LeakLookupClient(http, keys, cache, options.use_cache)
            for em in ordered_emails[: caps["leak_lookup"]]:
                res = ll.search_email(em)
                _track_result(report, "leak_lookup", res)
                if res.get("status") == "hit":
                    bucket = _ensure_email_bucket(report, em)
                    _add_hit(bucket, "leak_lookup")
                    bucket["leak_hits"].extend(res.get("breaches") or [])
                if res.get("status") in {"auth_error", "rate_limited", "quota_exhausted"}:
                    break

        if "intelx" in enabled:
            ix = IntelXClient(http, keys, cache, options.use_cache)
            for em in ordered_emails[: caps["intelx"]]:
                res = ix.search_term(em)
                _track_result(report, "intelx", res)
                if res.get("status") == "hit":
                    bucket = _ensure_email_bucket(report, em)
                    _add_hit(bucket, "intelx")
                    bucket["intelx_records"] = int(res.get("count") or 0)
                if res.get("status") in {"auth_error", "rate_limited", "quota_exhausted"}:
                    break

        if "breachdirectory" in enabled:
            bd = BreachDirectoryClient(http, keys, cache, options.use_cache)
            for em in ordered_emails[: caps["breachdirectory"]]:
                res = bd.search_email(em)
                _track_result(report, "breachdirectory", res)
                if res.get("status") == "hit":
                    bucket = _ensure_email_bucket(report, em)
                    _add_hit(bucket, "breachdirectory")
                    bucket["leak_hits"].extend(res.get("sources") or ["breachdirectory"])
                if res.get("status") in {"auth_error", "rate_limited", "quota_exhausted"}:
                    break

        if "emailrep" in enabled:
            er = EmailRepClient(http, keys, cache, options.use_cache)
            for em in ordered_emails[: caps["email_reputation"]]:
                res = er.check(em)
                _track_result(report, "emailrep", res)
                if res.get("status") in {"hit", "not_found"} and res.get("reputation") is not None:
                    bucket = _ensure_email_bucket(report, em)
                    bucket["emailrep_score"] = str(res.get("reputation") or "")
                    if res.get("status") == "hit":
                        _add_hit(bucket, "emailrep")
                    bucket["details"]["emailrep"] = {
                        "reputation": res.get("reputation"),
                        "data_breach": res.get("data_breach"),
                        "credentials_leaked": res.get("credentials_leaked"),
                        "references": res.get("references"),
                        "profiles": res.get("profiles"),
                    }
                if res.get("status") in {"auth_error", "rate_limited", "quota_exhausted"}:
                    break

        if "abstract_email" in enabled:
            ab = AbstractEmailClient(http, keys, cache, options.use_cache)
            for em in ordered_emails[: caps["email_verify"]]:
                res = ab.check(em)
                _track_result(report, "abstract_email", res)
                if res.get("deliverability"):
                    bucket = _ensure_email_bucket(report, em)
                    bucket["deliverability_status"] = bucket["deliverability_status"] or str(res["deliverability"])
                    bucket["catch_all"] = bucket["catch_all"] or bool(res.get("catch_all"))
                    if res.get("status") == "hit":
                        _add_hit(bucket, "abstract_email")
                if res.get("status") in {"auth_error", "rate_limited", "quota_exhausted"}:
                    break

        if "gravatar" in enabled:
            gv = GravatarKeyClient(http, keys, cache, options.use_cache)
            for em in ordered_emails[: caps["gravatar"]]:
                res = gv.fetch_profile(em)
                _track_result(report, "gravatar", res)
                if res.get("status") == "hit":
                    bucket = _ensure_email_bucket(report, em)
                    _add_hit(bucket, "gravatar")
                    bucket["gravatar_extended"] = res.get("profile") or {}
                if res.get("status") in {"auth_error", "rate_limited", "quota_exhausted"}:
                    break

        # ── Etap 4: Kaskadowa weryfikacja dostarczalności + PDL ──────────────
        verifiers = [
            (vid, cls)
            for vid, cls in (
                ("zerobounce", ZeroBounceClient),
                ("bouncer", BouncerClient),
                ("mailboxlayer", MailboxlayerClient),
            )
            if vid in enabled
        ]
        if verifiers:
            primary_id, primary_cls = verifiers[0]
            fallback_list = verifiers[1:]
            primary_client = primary_cls(http, keys, cache, options.use_cache)
            for em in ordered_emails[: caps["email_verify"]]:
                bucket = _ensure_email_bucket(report, em)
                if bucket["deliverability_status"]:
                    continue
                res = primary_client.verify(em)
                _track_result(report, primary_id, res)
                if res.get("status") in {"quota_exhausted", "rate_limited", "auth_error", "error"} and fallback_list:
                    fb_id, fb_cls = fallback_list[0]
                    fb_res = fb_cls(http, keys, cache, options.use_cache).verify(em)
                    _track_result(report, fb_id, fb_res)
                    res = fb_res
                if res.get("deliverability"):
                    bucket["deliverability_status"] = str(res["deliverability"])
                    bucket["catch_all"] = bucket["catch_all"] or bool(res.get("catch_all"))
                    if res.get("deliverability") == "valid" and not bucket["catch_all"]:
                        _add_hit(bucket, str(res["provider"]))

        if "pdl" in enabled:
            pdl = PDLClient(http, keys, cache, options.use_cache)
            for em in ordered_emails[: caps["pdl"]]:
                res = pdl.enrich(email=em)
                _track_result(report, "pdl", res)
                if res.get("email_exists"):
                    bucket = _ensure_email_bucket(report, em)
                    bucket["pdl_exists"] = True
                    _add_hit(bucket, "pdl")
                if res.get("status") in {"auth_error", "rate_limited", "quota_exhausted"}:
                    break

        # Oznacz znalezione publiczne adresy z dorkingu / GitHuba / CEIDG
        for em in found_public:
            bucket = _ensure_email_bucket(report, em)
            bucket["dorking_hit"] = True
            _add_hit(bucket, "dorking_public")

    except KeyboardInterrupt:
        report.aborted = True
        report.warnings.append("Przerwano potok --need-api-free przez użytkownika (Ctrl+C).")
    finally:
        if owns_cache:
            cache.close()

    report.found_public_emails = list(found_public.keys())
    report.b2b_found_emails = list(b2b_found.keys())
    report.discovered_pivots = list(pivots.keys())[:40]
    report.warnings = [keys.redact_text(w) for w in report.warnings]
    return report


def apply_free_apis_to_assessments(
    assessments: list[CandidateAssessment],
    report: FreeApiReport,
    *,
    birth_years: tuple[int, ...] = (),
) -> None:
    """Łączy wyniki `--need-api-free` z ocenami bez podwójnego liczenia z `--leaks`/`--identity`."""
    known_emails = {a.email.lower() for a in assessments}

    # Dodaj publicznie znalezione e-maile (jeśli jeszcze ich nie ma na liście)
    for extra_email in dict.fromkeys([*report.found_public_emails, *report.b2b_found_emails]):
        if "@" not in extra_email or extra_email in known_emails:
            continue
        local, domain = extra_email.split("@", 1)
        assessments.append(
            CandidateAssessment(
                email=extra_email,
                local_part=local,
                domain=domain,
                pattern="discovered_public" if extra_email in report.found_public_emails else "b2b_finder",
                pattern_score=10,
                score=10,
                confidence="niskie",
                pattern_type="discovered",
                reasons=["Adres odkryty bezpośrednio przez źródło --need-api-free."],
            )
        )
        known_emails.add(extra_email)

    for item in assessments:
        bucket = report.per_email.get(item.email.lower())
        if not bucket:
            continue

        delta = 0
        notes: list[str] = []

        if bucket.get("dorking_hit"):
            delta += 14
            notes.append("Znaleziono jawnie w publicznym dorkingu/kodzie/rejestrze (+14).")

        if bucket.get("b2b_finder_hit"):
            delta += 12
            notes.append("Potwierdzony przez B2B finder dla domeny firmowej (+12).")

        # Wycieki z nowych źródeł (bez podwójnego naliczania jeśli `--leaks` już wykryło wyciek!)
        new_leak_sources = [s for s in bucket["sources_hit"] if s in {"enzoic", "leak_lookup", "breachdirectory", "intelx"}]
        if new_leak_sources:
            already_had_leak = bool(item.breaches)
            pts = min(10, 4 * len(new_leak_sources)) if already_had_leak else min(16, 8 + 4 * (len(new_leak_sources) - 1))
            delta += pts
            notes.append(f"Sygnały z {', '.join(new_leak_sources)} (+{pts}).")

        if "hudsonrock_v3" in bucket["sources_hit"] and not item.infostealer.get("email_hit"):
            delta += 10
            notes.append("Potwierdzenie infostealer Hudson Rock v3 (+10).")

        # Rozszerzony Gravatar (dodajemy punkty tylko za nowe pola / spójność rocznika)
        gv = bucket.get("gravatar_extended") or {}
        if gv:
            already_grav = bool((item.identity or {}).get("gravatar", {}).get("status") == "hit")
            reg_date = str(gv.get("registration_date") or "")
            if reg_date and birth_years:
                match = _YEAR_RE.search(reg_date)
                if match and int(match.group(1)) < min(birth_years):
                    if "anomalie_czasowe" not in item.flags:
                        item.flags.append("anomalie_czasowe")
                    notes.append(f"Gravatar registration_date ({match.group(1)}) wcześniejsza niż rocznik.")
            if not already_grav:
                delta += 10
                notes.append("Rozszerzony profil Gravatar API v3 (+10).")
            elif gv.get("registration_date") or gv.get("interests"):
                delta += 2
                notes.append("Rozszerzone metadane Gravatar z kluczem API (+2).")

        # EmailRep
        er = (bucket.get("details") or {}).get("emailrep") or {}
        if er:
            rep = str(er.get("reputation") or "")
            if er.get("data_breach") and not item.breaches:
                delta += 6
                notes.append("EmailRep potwierdza historię wycieków (+6).")
            elif rep in {"high", "medium"}:
                delta += 3
                notes.append(f"EmailRep reputacja={rep} (+3).")

        # Dostarczalność (z ochroną catch-all!)
        deliv = str(bucket.get("deliverability_status") or "").lower()
        catch_all = bool(bucket.get("catch_all"))
        if catch_all:
            if "domena_catch_all" not in item.flags:
                item.flags.append("domena_catch_all")
            notes.append("Domena catch-all — pozytywny SMTP nie jest dowodem istnienia skrzynki.")
        elif deliv in {"valid", "deliverable"}:
            delta += 8
            notes.append("Weryfikacja dostarczalności potwierdziła aktywną skrzynkę (+8).")
        elif deliv in {"invalid", "undeliverable"}:
            delta -= 18
            notes.append("Weryfikacja dostarczalności: skrzynka nieistniejąca/invalid (-18).")

        # PDL (plan Free obfuskuje e-maile — wyłącznie słaby sygnał +3 pkt!)
        if bucket.get("pdl_exists"):
            delta += 3
            notes.append("PDL sygnalizuje istnienie powiązanego e-maila (dane obfuskowane, +3).")

        bucket["score_delta"] = delta
        item.free_apis = bucket
        item.score = max(0, min(100, item.score + delta))
        item.reasons.extend(notes)
        item.confidence = _confidence_label(
            item.score,
            bool(
                item.breaches
                or item.infostealer.get("email_hit")
                or bucket["sources_hit"]
                or (item.ghunt_summary and item.ghunt_summary.get("exists"))
                or (item.user_scanner and item.user_scanner.get("registered_count", 0) > 0)
            ),
        )

    assessments.sort(key=lambda a: (-a.score, a.email))


def merge_free_apis_into_report(report_target: LeaksReport, free_report: FreeApiReport) -> None:
    """Dołącza podsumowanie `--need-api-free` do głównego raportu."""
    report_target.free_api_results = free_report.to_dict()
    for w in free_report.warnings:
        if w not in report_target.warnings:
            report_target.warnings.append(w)
    if free_report.aborted:
        report_target.aborted = True


def format_free_api_summary(report: FreeApiReport, assessments: list[CandidateAssessment], top_n: int = 8) -> str:
    """Formatuje zwięzłe podsumowanie `--need-api-free` (EN domyślnie, `--pl` PL)."""
    from namesur.i18n import tr

    lines = [
        f"=== {tr('Free API Keys Summary (--need-api-free)', 'Podsumowanie darmowych kluczy API (--need-api-free)')} ===",
        f"{tr('Active services', 'Aktywne usługi')}: {len(report.active_services)}/33 | {tr('Missing keys', 'Brakujące klucze')}: {len(report.missing_services)}",
    ]
    if report.credits_used:
        used_str = ", ".join(f"{k}={int(v)}" for k, v in sorted(report.credits_used.items()))
        lines.append(f"{tr('Credits used in session', 'Zużyte kredyty w sesji')}: {used_str}")
    if report.one_time_credits_used:
        ot_str = ", ".join(f"{k}={int(v)}" for k, v in sorted(report.one_time_credits_used.items()))
        lines.append(f"{tr('WARNING — consumed ONE-TIME starter credits', 'UWAGA — zużyto z pul JEDNORAZOWYCH')}: {ot_str}")
    if report.found_public_emails:
        lines.append(f"{tr('Publicly discovered emails', 'Publicznie znalezione adresy (dorking/kod/rejestry)')}: {', '.join(report.found_public_emails[:8])}")
    if report.b2b_found_emails:
        lines.append(f"{tr('B2B finder emails', 'Adresy B2B finder')}: {', '.join(report.b2b_found_emails[:8])}")

    if report.company_context:
        lines.append(tr("Company / domain context (separate from candidate score):", "Kontekst firmowy / domenowy (osobno od oceny kandydatów):"))
        for k in list(report.company_context.keys())[:5]:
            val = report.company_context[k]
            if isinstance(val, dict):
                sub_hits = [sk for sk, sv in val.items() if isinstance(sv, dict) and sv.get("status") == "hit"]
                if sub_hits:
                    lines.append(f"  - {k}: {', '.join(sub_hits)}")
                elif val.get("status") == "hit":
                    lines.append(f"  - {k}: hit")

    hit_rows = [a for a in assessments if a.free_apis and a.free_apis.get("sources_hit")]
    if hit_rows:
        lines.append(f"{tr('Evidence matrix (--need-api-free, top', 'Macierz dowodów (--need-api-free, top')} {min(top_n, len(hit_rows))}):")
        for a in hit_rows[:top_n]:
            fa = a.free_apis or {}
            srcs = ",".join(fa.get("sources_hit") or [])
            deliv = fa.get("deliverability_status") or "-"
            ca = " (catch-all)" if fa.get("catch_all") else ""
            lines.append(f"  - {a.email} [{a.score}/100, Δ{fa.get('score_delta', 0):+d}] | {tr('sources', 'źródła')}={srcs} | smtp={deliv}{ca}")

    if report.discovered_pivots:
        lines.append(f"{tr('Discovered pivots', 'Nowe tropy')} ({len(report.discovered_pivots)}): {', '.join(report.discovered_pivots[:6])}")

    for w in report.warnings[:8]:
        lines.append(f"{tr('Note', 'Uwaga')}: {w}")

    return "\n".join(lines)
