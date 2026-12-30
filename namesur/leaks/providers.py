"""Klienci i defensywne parsery czterech darmowych publicznych API (bez kluczy i bez haseł)."""

from __future__ import annotations

import hashlib
import re
import urllib.parse
from typing import Any

from namesur.domains import ALL_PUBLIC_EMAIL_DOMAINS
from namesur.leaks.cache import LeaksCache
from namesur.leaks.http_client import RateLimitedHttpClient
from namesur.leaks.models import LeakOptions, ProviderOutcome

LEAKCHECK_BASE = "https://leakcheck.io/api/public"
XPOSEDORNOT_BASE = "https://api.xposedornot.com"
HUDSONROCK_BASE = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"
HIBP_CATALOG_BASE = "https://haveibeenpwned.com/api/v3"

# Popularne publiczne domeny pocztowe pomijane w Hudson Rock search-by-domain
# (zawiera pl, global, proton, tuta, microsoft, microsoft_regional i PROTON_ALIAS_DOMAINS)
PUBLIC_EMAIL_DOMAINS: frozenset[str] = ALL_PUBLIC_EMAIL_DOMAINS

_SENSITIVE_KEY_MARKERS = ("password", "passwd", "secret", "cookie", "token", "credential")


def is_public_email_domain(domain: str) -> bool:
    """Sprawdza, czy domena należy do masowych publicznych dostawców poczty."""
    return domain.strip().lower() in PUBLIC_EMAIL_DOMAINS


def hash_email_for_leakcheck(email: str, length: int = 24) -> str:
    """Zwraca skrót SHA-256 znormalizowanego e-maila obcięty do `length` znaków hex."""
    normalized = email.strip().lower().encode("utf-8")
    return hashlib.sha256(normalized).hexdigest()[:length]


def _sanitize_dict(obj: Any, depth: int = 0) -> Any:
    """Usuwa z odpowiedzi pola mogące wyglądać jak surowe poświadczenia."""
    if depth > 4:
        return None
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for key, value in obj.items():
            key_lower = str(key).lower()
            if any(marker in key_lower for marker in _SENSITIVE_KEY_MARKERS):
                continue
            cleaned[str(key)] = _sanitize_dict(value, depth + 1)
        return cleaned
    if isinstance(obj, list):
        return [_sanitize_dict(item, depth + 1) for item in obj[:50]]
    return obj


# ─────────────────────────────────────────────────────────────
#  1. LeakCheck Public API
# ─────────────────────────────────────────────────────────────

def parse_leakcheck_response(payload: Any) -> tuple[str, dict[str, Any], str]:
    """Parsuje odpowiedź LeakCheck Public API.

    Obsługuje zarówno ``{"success": false, "error": "Not found"}`` jak i ``found: 0``.
    """
    if not isinstance(payload, dict):
        return "error", {}, "Nieprawidłowy format odpowiedzi LeakCheck (oczekiwano JSON)."

    success = payload.get("success")
    error_text = str(payload.get("error") or "").strip()

    if success is False:
        if "not found" in error_text.lower() or not error_text:
            return "not_found", {"found": 0, "fields": [], "sources": []}, ""
        return "error", {}, f"LeakCheck błąd: {error_text}"

    raw_found = payload.get("found", 0)
    try:
        found = int(raw_found)
    except (TypeError, ValueError):
        found = 0

    raw_fields = payload.get("fields") or []
    fields = [str(f).strip() for f in raw_fields if str(f).strip()] if isinstance(raw_fields, list) else []

    raw_sources = payload.get("sources") or []
    sources: list[dict[str, str]] = []
    if isinstance(raw_sources, list):
        for src in raw_sources:
            if isinstance(src, dict):
                name = str(src.get("name") or "").strip()
                date = str(src.get("date") or "").strip()
                if name:
                    sources.append({"name": name, "date": date})
            elif isinstance(src, str) and src.strip():
                sources.append({"name": src.strip(), "date": ""})

    if found <= 0 and not sources:
        return "not_found", {"found": 0, "fields": [], "sources": []}, ""

    return (
        "hit",
        {
            "found": max(found, len(sources)),
            "fields": fields,
            "sources": sources,
        },
        "",
    )


class LeakCheckClient:
    """Klient publicznego API LeakCheck (domyślnie SHA-256 obcięty do 24 znaków)."""

    name = "leakcheck"

    def __init__(
        self,
        http: RateLimitedHttpClient,
        cache: LeaksCache,
        options: LeakOptions,
    ) -> None:
        self.http = http
        self.cache = cache
        self.options = options
        self.halted_reason: str | None = None

    def check_email(self, email: str) -> ProviderOutcome:
        if self.halted_reason:
            return ProviderOutcome(provider=self.name, status="rate_limited", message=self.halted_reason)

        normalized = email.strip().lower()
        query_val = (
            hash_email_for_leakcheck(normalized, length=24)
            if self.options.use_hash_leakcheck
            else normalized
        )
        if len(query_val) < 3:
            return ProviderOutcome(
                provider=self.name,
                status="error",
                message="Zapytanie LeakCheck musi mieć co najmniej 3 znaki.",
            )

        mode_prefix = "sha256_24" if self.options.use_hash_leakcheck else "plain"
        cache_key = f"{mode_prefix}:{query_val}"

        if self.options.use_cache:
            cached = self.cache.get_response(self.name, cache_key, self.options.result_ttl_seconds)
            if cached is not None:
                status, data, msg = parse_leakcheck_response(cached)
                return ProviderOutcome(
                    provider=self.name,
                    status=status,
                    message=msg,
                    from_cache=True,
                    data={**data, "hashed": self.options.use_hash_leakcheck},
                )

        url = f"{LEAKCHECK_BASE}?check={urllib.parse.quote(query_val, safe='')}"
        resp = self.http.get_json(
            self.name,
            url,
            min_interval=self.options.leakcheck_interval,
        )
        if resp.status_code is not None:
            self.cache.record_request(self.name)

        if resp.rate_limited:
            self.halted_reason = "LeakCheck zwrócił HTTP 429 — wstrzymano dalsze zapytania."
            return ProviderOutcome(provider=self.name, status="rate_limited", message=self.halted_reason)

        if resp.status_code == 400:
            return ProviderOutcome(
                provider=self.name,
                status="error",
                message="LeakCheck HTTP 400 (nieprawidłowe zapytanie).",
            )

        if resp.status_code in (401, 403, 422):
            return ProviderOutcome(
                provider=self.name,
                status="error",
                message=f"LeakCheck HTTP {resp.status_code} ({resp.error}).",
            )

        if resp.status_code is None or resp.status_code >= 500 or resp.data is None:
            return ProviderOutcome(
                provider=self.name,
                status="error",
                message=resp.error or "Brak poprawnej odpowiedzi JSON z LeakCheck.",
            )

        if isinstance(resp.data, dict):
            self.cache.set_response(self.name, cache_key, resp.data)

        status, data, msg = parse_leakcheck_response(resp.data)
        return ProviderOutcome(
            provider=self.name,
            status=status,
            message=msg,
            from_cache=False,
            data={**data, "hashed": self.options.use_hash_leakcheck},
        )


# ─────────────────────────────────────────────────────────────
#  2. XposedOrNot Public API
# ─────────────────────────────────────────────────────────────

def flatten_xon_breaches(raw_breaches: Any) -> list[str]:
    """Bezpiecznie spłaszcza zagnieżdżoną tablicę `breaches` (np. `list[list[str]]`)."""
    result: list[str] = []
    if isinstance(raw_breaches, str):
        stripped = raw_breaches.strip()
        if stripped:
            result.extend(part.strip() for part in stripped.split(";") if part.strip())
    elif isinstance(raw_breaches, list):
        for item in raw_breaches:
            result.extend(flatten_xon_breaches(item))
    return result


def parse_xon_check_email(payload: Any) -> tuple[str, dict[str, Any], str]:
    """Parsuje `/v1/check-email/{email}`.

    UWAGA: XposedOrNot zwraca HTTP 200 nawet przy braku trafienia (`{"Error": "Not found", "email": null}`).
    """
    if not isinstance(payload, dict):
        return "error", {}, "Nieprawidłowy format odpowiedzi XposedOrNot check-email."

    error_val = payload.get("Error") or payload.get("error")
    if error_val:
        if "not found" in str(error_val).lower():
            return "not_found", {"breaches": []}, ""
        return "error", {}, f"XposedOrNot błąd: {error_val}"

    breaches = flatten_xon_breaches(payload.get("breaches"))
    # Deduplikacja przy zachowaniu kolejności
    unique_breaches = list(dict.fromkeys(breaches))
    if not unique_breaches:
        return "not_found", {"breaches": []}, ""

    return "hit", {"breaches": unique_breaches}, ""


def parse_xon_breach_analytics(payload: Any) -> dict[str, Any]:
    """Defensywnie parsuje `/v1/breach-analytics?email=...` (mieszane PascalCase/snake_case)."""
    if not isinstance(payload, dict):
        return {}

    summary_raw = payload.get("BreachesSummary") or {}
    summary_sites: list[str] = []
    if isinstance(summary_raw, dict):
        summary_sites = flatten_xon_breaches(summary_raw.get("site"))

    exposed_raw = payload.get("ExposedBreaches") or {}
    details_list: list[dict[str, Any]] = []
    raw_details = exposed_raw.get("breaches_details") if isinstance(exposed_raw, dict) else None
    if isinstance(raw_details, list):
        for entry in raw_details:
            if not isinstance(entry, dict):
                continue
            breach_name = str(entry.get("breach") or "").strip()
            if not breach_name:
                continue
            records_raw = entry.get("xposed_records")
            records = int(records_raw) if isinstance(records_raw, int) else None
            details_list.append(
                {
                    "breach": breach_name,
                    "details": str(entry.get("details") or "").strip(),
                    "domain": str(entry.get("domain") or "").strip(),
                    "industry": str(entry.get("industry") or "").strip(),
                    "password_risk": str(entry.get("password_risk") or "").strip(),
                    "references": str(entry.get("references") or "").strip(),
                    "searchable": str(entry.get("searchable") or "").strip(),
                    "xposed_date": str(entry.get("xposed_date") or "").strip(),
                    "xposed_records": records,
                }
            )

    metrics_raw = payload.get("BreachMetrics") or {}
    risk_info: dict[str, Any] | None = None
    industries: list[Any] = []
    if isinstance(metrics_raw, dict):
        risk_list = metrics_raw.get("risk")
        if isinstance(risk_list, list) and risk_list and isinstance(risk_list[0], dict):
            risk_info = {
                "risk_label": str(risk_list[0].get("risk_label") or ""),
                "risk_score": risk_list[0].get("risk_score"),
            }
        raw_ind = metrics_raw.get("industry")
        if isinstance(raw_ind, list):
            industries = raw_ind

    pastes_raw = payload.get("PastesSummary") or {}
    pastes_count = 0
    if isinstance(pastes_raw, dict):
        try:
            pastes_count = int(pastes_raw.get("cnt") or 0)
        except (TypeError, ValueError):
            pastes_count = 0

    return {
        "summary_sites": list(dict.fromkeys(summary_sites)),
        "breaches_details": details_list,
        "risk": risk_info,
        "industries": industries,
        "pastes_count": pastes_count,
    }


def parse_xon_catalog(payload: Any) -> list[dict[str, Any]]:
    """Parsuje `/v1/breaches` (tablica `exposedBreaches` w konwencji camelCase)."""
    raw_list: Any = None
    if isinstance(payload, dict):
        raw_list = payload.get("exposedBreaches") or payload.get("ExposedBreaches")
    elif isinstance(payload, list):
        raw_list = payload

    if not isinstance(raw_list, list):
        return []

    catalog: list[dict[str, Any]] = []
    for entry in raw_list:
        if not isinstance(entry, dict):
            continue
        breach_id = str(entry.get("breachID") or "").strip()
        if not breach_id:
            continue
        exposed_data = entry.get("exposedData") or []
        data_classes = (
            [str(d).strip() for d in exposed_data if str(d).strip()]
            if isinstance(exposed_data, list)
            else []
        )
        records_raw = entry.get("exposedRecords")
        try:
            records = int(records_raw) if records_raw is not None else None
        except (TypeError, ValueError):
            records = None

        catalog.append(
            {
                "breachID": breach_id,
                "breachedDate": str(entry.get("breachedDate") or "").strip(),
                "domain": str(entry.get("domain") or "").strip(),
                "industry": str(entry.get("industry") or "").strip(),
                "exposedData": data_classes,
                "exposedRecords": records,
                "passwordRisk": str(entry.get("passwordRisk") or "").strip(),
                "verified": bool(entry.get("verified")) if entry.get("verified") is not None else None,
                "breachType": str(entry.get("breachType") or "").strip(),
            }
        )
    return catalog


class XposedOrNotClient:
    """Klient XposedOrNot z trwałym limitem rolling-window (25/godz. i 100/dzień)."""

    name = "xposedornot"
    catalog_name = "xposedornot_breaches"

    def __init__(
        self,
        http: RateLimitedHttpClient,
        cache: LeaksCache,
        options: LeakOptions,
    ) -> None:
        self.http = http
        self.cache = cache
        self.options = options
        self.halted_reason: str | None = None

    def _has_budget(self) -> tuple[bool, str]:
        budget = self.cache.get_budget_usage(
            self.name,
            hourly_limit=self.options.xon_hourly_limit,
            daily_limit=self.options.xon_daily_limit,
        )
        if budget["remaining_hour"] <= 0:
            return False, (
                f"Wyczerpano godzinowy budżet XposedOrNot "
                f"({budget['used_last_hour']}/{budget['hourly_limit']})."
            )
        if budget["remaining_day"] <= 0:
            return False, (
                f"Wyczerpano dzienny budżet XposedOrNot "
                f"({budget['used_last_day']}/{budget['daily_limit']})."
            )
        return True, ""

    def get_budget_snapshot(self) -> dict[str, int]:
        return self.cache.get_budget_usage(
            self.name,
            hourly_limit=self.options.xon_hourly_limit,
            daily_limit=self.options.xon_daily_limit,
        )

    def fetch_catalog(self) -> tuple[list[dict[str, Any]], str]:
        """Pobiera i cachuje globalny katalog `/v1/breaches` (TTL 7 dni)."""
        if self.options.use_cache:
            cached = self.cache.get_catalog(self.catalog_name, self.options.catalog_ttl_seconds)
            if cached is not None:
                return cached, "cache"

        if self.halted_reason:
            return [], "rate_limited"

        has_budget, _reason = self._has_budget()
        if not has_budget:
            return [], "skipped_quota"

        resp = self.http.get_json(
            self.name,
            f"{XPOSEDORNOT_BASE}/v1/breaches",
            min_interval=self.options.xposedornot_interval,
        )
        if resp.status_code is not None:
            self.cache.record_request(self.name)

        if resp.rate_limited:
            self.halted_reason = "XposedOrNot zwrócił HTTP 429 — wstrzymano dalsze zapytania."
            return [], "rate_limited"

        if resp.status_code != 200 or resp.data is None:
            return [], "error"

        catalog = parse_xon_catalog(resp.data)
        if catalog:
            self.cache.set_catalog(self.catalog_name, catalog)
        return catalog, "ok"

    def check_email(self, email: str) -> ProviderOutcome:
        if self.halted_reason:
            return ProviderOutcome(provider=self.name, status="rate_limited", message=self.halted_reason)

        normalized = email.strip().lower()
        cache_key = f"check:{normalized}"

        if self.options.use_cache:
            cached = self.cache.get_response(self.name, cache_key, self.options.result_ttl_seconds)
            if cached is not None:
                status, data, msg = parse_xon_check_email(cached)
                return ProviderOutcome(
                    provider=self.name,
                    status=status,
                    message=msg,
                    from_cache=True,
                    data=data,
                )

        has_budget, reason = self._has_budget()
        if not has_budget:
            return ProviderOutcome(provider=self.name, status="skipped_quota", message=reason)

        url = f"{XPOSEDORNOT_BASE}/v1/check-email/{urllib.parse.quote(normalized, safe='')}"
        resp = self.http.get_json(
            self.name,
            url,
            min_interval=self.options.xposedornot_interval,
        )
        if resp.status_code is not None:
            self.cache.record_request(self.name)

        if resp.rate_limited:
            self.halted_reason = "XposedOrNot zwrócił HTTP 429 — wstrzymano dalsze zapytania."
            return ProviderOutcome(provider=self.name, status="rate_limited", message=self.halted_reason)

        if resp.status_code == 404:
            return ProviderOutcome(provider=self.name, status="not_found", data={"breaches": []})

        if resp.status_code != 200 or resp.data is None:
            return ProviderOutcome(
                provider=self.name,
                status="error",
                message=resp.error or f"XposedOrNot HTTP {resp.status_code}.",
            )

        if isinstance(resp.data, dict):
            self.cache.set_response(self.name, cache_key, resp.data)

        status, data, msg = parse_xon_check_email(resp.data)
        return ProviderOutcome(provider=self.name, status=status, message=msg, data=data)

    def fetch_breach_analytics(self, email: str) -> ProviderOutcome:
        if self.halted_reason:
            return ProviderOutcome(provider=self.name, status="rate_limited", message=self.halted_reason)

        normalized = email.strip().lower()
        cache_key = f"analytics:{normalized}"

        if self.options.use_cache:
            cached = self.cache.get_response(self.name, cache_key, self.options.result_ttl_seconds)
            if cached is not None:
                parsed = parse_xon_breach_analytics(cached)
                return ProviderOutcome(
                    provider=self.name,
                    status="hit" if (parsed.get("breaches_details") or parsed.get("summary_sites")) else "not_found",
                    from_cache=True,
                    data=parsed,
                )

        has_budget, reason = self._has_budget()
        if not has_budget:
            return ProviderOutcome(provider=self.name, status="skipped_quota", message=reason)

        url = (
            f"{XPOSEDORNOT_BASE}/v1/breach-analytics?email="
            f"{urllib.parse.quote(normalized, safe='')}"
        )
        resp = self.http.get_json(
            self.name,
            url,
            min_interval=self.options.xposedornot_interval,
        )
        if resp.status_code is not None:
            self.cache.record_request(self.name)

        if resp.rate_limited:
            self.halted_reason = "XposedOrNot zwrócił HTTP 429 — wstrzymano dalsze zapytania."
            return ProviderOutcome(provider=self.name, status="rate_limited", message=self.halted_reason)

        if resp.status_code != 200 or resp.data is None:
            return ProviderOutcome(
                provider=self.name,
                status="error",
                message=resp.error or f"XposedOrNot analytics HTTP {resp.status_code}.",
            )

        if isinstance(resp.data, dict):
            self.cache.set_response(self.name, cache_key, resp.data)

        parsed = parse_xon_breach_analytics(resp.data)
        has_hit = bool(parsed.get("breaches_details") or parsed.get("summary_sites"))
        return ProviderOutcome(
            provider=self.name,
            status="hit" if has_hit else "not_found",
            data=parsed,
        )


# ─────────────────────────────────────────────────────────────
#  3. Hudson Rock Cavalier v2 (defensywny parser)
# ─────────────────────────────────────────────────────────────

_HR_NEGATIVE_PHRASES = (
    "not associated with a computer that was infected",
    "not found",
    "never been compromised",
    "no results",
    "no stealers",
    "not compromised",
)

_HR_COUNT_KEYS = (
    "total_corporate_services",
    "total_user_services",
    "totalStealers",
    "total",
    "employees",
    "users",
    "count",
    "found",
)

# Regexy wydobywające nazwę użytkownika systemu i plik wykonywalny ze ścieżki malware_path
_HR_WIN_USER_RE = re.compile(r"[A-Za-z]:\\Users\\([^\\/\r\n]+)\\", re.IGNORECASE)
_HR_UNIX_USER_RE = re.compile(r"/(?:Users|home)/([^/\r\n]+)/")
_HR_EXE_RE = re.compile(r"([^\\/\r\n]+\.(?:exe|dll|bat|ps1|vbs|scr|zip|rar|js|py|sh))$", re.IGNORECASE)


def extract_hudsonrock_stealers(stealers: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Wyciąga metadane infekcji infostealer (bez haseł!) wraz z nazwą usera OS z `malware_path`."""
    if not isinstance(stealers, list):
        return [], []
    records: list[dict[str, Any]] = []
    os_users: dict[str, None] = {}

    for item in stealers:
        if not isinstance(item, dict):
            continue
        malware_path = str(item.get("malware_path") or "").strip()
        os_user = ""
        m_win = _HR_WIN_USER_RE.search(malware_path)
        m_unix = _HR_UNIX_USER_RE.search(malware_path) if not m_win else None
        if m_win:
            os_user = m_win.group(1).strip()
        elif m_unix:
            os_user = m_unix.group(1).strip()
        if os_user and os_user.lower() not in {"public", "default", "administrator", "root", "user"}:
            os_users.setdefault(os_user, None)

        m_exe = _HR_EXE_RE.search(malware_path)
        malware_exe = m_exe.group(1) if m_exe else ""

        top_logins_raw = item.get("top_logins")
        top_logins = (
            [str(x).strip() for x in top_logins_raw[:10] if str(x).strip()]
            if isinstance(top_logins_raw, list)
            else []
        )
        antiviruses_raw = item.get("antiviruses")
        antiviruses = (
            [str(x).strip() for x in antiviruses_raw[:10] if str(x).strip()]
            if isinstance(antiviruses_raw, list)
            else []
        )

        # BEZPIECZEŃSTWO: wartości `top_passwords` są usuwane — zostawiamy tylko flagę logiczną!
        has_top_passwords = bool(item.get("top_passwords"))

        records.append(
            {
                "date_compromised": str(item.get("date_compromised") or ""),
                "computer_name": str(item.get("computer_name") or ""),
                "operating_system": str(item.get("operating_system") or ""),
                "os_username": os_user,
                "malware_path": malware_path,
                "malware_executable": malware_exe,
                "ip": str(item.get("ip") or ""),
                "antiviruses": antiviruses,
                "total_corporate_services": item.get("total_corporate_services"),
                "total_user_services": item.get("total_user_services"),
                "top_logins": top_logins,
                "has_top_passwords": has_top_passwords,
            }
        )

    return records, list(os_users.keys())


def parse_hudsonrock_response(payload: Any) -> tuple[str, dict[str, Any], str]:
    """Defensywny parser dla publicznych endpointów Hudson Rock Cavalier v2.

    Schemat JSON endpointów v2 nie jest formalnie specyfikowany w dokumentacji v3,
    dlatego nie zakładamy sztywnych zagnieżdżonych pól. Funkcja zachowuje
    zsanityzowany słownik statystyczny i ustawia ``schema_unverified=True``,
    gdy kształt odpowiedzi nie pasuje do znanych wskaźników.
    """
    if not isinstance(payload, dict):
        return (
            "error",
            {"schema_unverified": True},
            "Nieprawidłowy format odpowiedzi Hudson Rock (oczekiwano obiektu JSON).",
        )

    sanitized = _sanitize_dict(payload)
    message = str(payload.get("message") or "").strip()
    message_lower = message.lower()

    stealers = payload.get("stealers")
    stealers_count = len(stealers) if isinstance(stealers, list) else None

    detected_counts: dict[str, int] = {}
    for key in _HR_COUNT_KEYS:
        val = payload.get(key)
        if isinstance(val, int) and not isinstance(val, bool):
            detected_counts[key] = val

    # Sprawdzenie sygnałów jednoznacznego braku trafienia
    if message_lower and any(phrase in message_lower for phrase in _HR_NEGATIVE_PHRASES):
        if not stealers_count and all(v == 0 for v in detected_counts.values()):
            return (
                "not_found",
                {
                    "hit": False,
                    "stealers_count": 0,
                    "counts": detected_counts,
                    "message": message,
                    "schema_unverified": False,
                    "raw_summary": sanitized,
                },
                "",
            )

    # Pozytywne sygnały ekspozycji
    positive_stealers = bool(stealers_count and stealers_count > 0)
    positive_counts = any(v > 0 for v in detected_counts.values())

    if positive_stealers or positive_counts:
        stealer_records, os_users = extract_hudsonrock_stealers(stealers)
        return (
            "hit",
            {
                "hit": True,
                "stealers_count": stealers_count if stealers_count is not None else 0,
                "counts": detected_counts,
                "stealer_records": stealer_records,
                "extracted_os_users": os_users,
                "message": message,
                "schema_unverified": False,
                "raw_summary": sanitized,
            },
            "",
        )

    # Jeśli klucz `stealers` istnieje jako pusta lista i liczniki są zerowe -> czysty brak
    if stealers_count == 0 or (detected_counts and all(v == 0 for v in detected_counts.values())):
        return (
            "not_found",
            {
                "hit": False,
                "stealers_count": 0,
                "counts": detected_counts,
                "message": message,
                "schema_unverified": False,
                "raw_summary": sanitized,
            },
            "",
        )

    # Nierozpoznany kształt JSON: nie zgadujemy trafienia ani czystego wyniku
    return (
        "not_found",
        {
            "hit": False,
            "stealers_count": None,
            "counts": detected_counts,
            "message": message,
            "schema_unverified": True,
            "raw_summary": sanitized,
        },
        "schema_unverified: odpowiedź Hudson Rock ma nierozpoznany schemat pól.",
    )


class HudsonRockClient:
    """Klient publicznych endpointów Hudson Rock Cavalier v2 osint-tools."""

    name = "hudsonrock"

    def __init__(
        self,
        http: RateLimitedHttpClient,
        cache: LeaksCache,
        options: LeakOptions,
    ) -> None:
        self.http = http
        self.cache = cache
        self.options = options
        self.halted_reason: str | None = None

    def _query(self, cache_key: str, url: str) -> ProviderOutcome:
        if self.halted_reason:
            return ProviderOutcome(provider=self.name, status="rate_limited", message=self.halted_reason)

        if self.options.use_cache:
            cached = self.cache.get_response(self.name, cache_key, self.options.result_ttl_seconds)
            if cached is not None:
                status, data, msg = parse_hudsonrock_response(cached)
                return ProviderOutcome(
                    provider=self.name,
                    status=status,
                    message=msg,
                    from_cache=True,
                    data=data,
                )

        resp = self.http.get_json(
            self.name,
            url,
            min_interval=self.options.hudsonrock_interval,
        )
        if resp.status_code is not None:
            self.cache.record_request(self.name)

        if resp.rate_limited:
            self.halted_reason = "Hudson Rock zwrócił HTTP 429 — wstrzymano dalsze zapytania."
            return ProviderOutcome(provider=self.name, status="rate_limited", message=self.halted_reason)

        if resp.status_code == 404:
            return ProviderOutcome(
                provider=self.name,
                status="not_found",
                data={"hit": False, "stealers_count": 0, "schema_unverified": False},
            )

        if resp.status_code != 200 or resp.data is None:
            return ProviderOutcome(
                provider=self.name,
                status="error",
                message=resp.error or f"Hudson Rock HTTP {resp.status_code}.",
            )

        if isinstance(resp.data, dict):
            self.cache.set_response(self.name, cache_key, resp.data)

        status, data, msg = parse_hudsonrock_response(resp.data)
        return ProviderOutcome(provider=self.name, status=status, message=msg, data=data)

    def search_by_email(self, email: str) -> ProviderOutcome:
        normalized = email.strip().lower()
        url = (
            f"{HUDSONROCK_BASE}/search-by-email?email="
            f"{urllib.parse.quote(normalized, safe='')}"
        )
        return self._query(f"email:{normalized}", url)

    def search_by_username(self, username: str) -> ProviderOutcome:
        normalized = username.strip().lower()
        if len(normalized) < 3:
            return ProviderOutcome(
                provider=self.name,
                status="disabled",
                message="Pominięto nick krótszy niż 3 znaki.",
            )
        url = (
            f"{HUDSONROCK_BASE}/search-by-username?username="
            f"{urllib.parse.quote(normalized, safe='')}"
        )
        return self._query(f"username:{normalized}", url)

    def search_by_domain(self, domain: str) -> ProviderOutcome:
        normalized = domain.strip().lower()
        if is_public_email_domain(normalized):
            return ProviderOutcome(
                provider=self.name,
                status="disabled",
                message=f"Pominięto publiczną domenę '{normalized}' w search-by-domain.",
            )
        url = (
            f"{HUDSONROCK_BASE}/search-by-domain?domain="
            f"{urllib.parse.quote(normalized, safe='')}"
        )
        return self._query(f"domain:{normalized}", url)


# ─────────────────────────────────────────────────────────────
#  4. HIBP — wyłącznie katalog publiczny (CC BY 4.0, bez klucza)
# ─────────────────────────────────────────────────────────────

def parse_hibp_catalog_entry(entry: Any) -> dict[str, Any] | None:
    """Normalizuje pojedynczy obiekt z katalogu `/api/v3/breaches`."""
    if not isinstance(entry, dict):
        return None
    name = str(entry.get("Name") or "").strip()
    if not name:
        return None
    raw_classes = entry.get("DataClasses") or []
    data_classes = (
        [str(c).strip() for c in raw_classes if str(c).strip()]
        if isinstance(raw_classes, list)
        else []
    )
    pwn_count_raw = entry.get("PwnCount")
    try:
        pwn_count = int(pwn_count_raw) if pwn_count_raw is not None else None
    except (TypeError, ValueError):
        pwn_count = None

    return {
        "Name": name,
        "Title": str(entry.get("Title") or name).strip(),
        "Domain": str(entry.get("Domain") or "").strip(),
        "BreachDate": str(entry.get("BreachDate") or "").strip(),
        "PwnCount": pwn_count,
        "DataClasses": data_classes,
        "IsVerified": bool(entry.get("IsVerified")) if entry.get("IsVerified") is not None else None,
        "IsSensitive": bool(entry.get("IsSensitive")) if entry.get("IsSensitive") is not None else None,
        "Description": str(entry.get("Description") or "").strip(),
    }


class HIBPCatalogClient:
    """Klient publicznego katalogu Have I Been Pwned (wymaga User-Agent, bez klucza)."""

    name = "hibp_catalog"
    catalog_name = "hibp_breaches"

    def __init__(
        self,
        http: RateLimitedHttpClient,
        cache: LeaksCache,
        options: LeakOptions,
    ) -> None:
        self.http = http
        self.cache = cache
        self.options = options
        self.halted_reason: str | None = None

    def fetch_catalog(self) -> tuple[list[dict[str, Any]], str]:
        """Pobiera i cachuje pełny katalog `/api/v3/breaches` (TTL 7 dni)."""
        if self.options.use_cache:
            cached = self.cache.get_catalog(self.catalog_name, self.options.catalog_ttl_seconds)
            if cached is not None:
                return cached, "cache"

        if self.halted_reason:
            return [], "rate_limited"

        resp = self.http.get_json(
            self.name,
            f"{HIBP_CATALOG_BASE}/breaches",
            min_interval=self.options.hibp_interval,
        )
        if resp.status_code is not None:
            self.cache.record_request(self.name)

        if resp.rate_limited:
            self.halted_reason = "HIBP zwrócił HTTP 429 — wstrzymano pobieranie katalogu."
            return [], "rate_limited"

        if resp.status_code != 200 or not isinstance(resp.data, list):
            return [], "error"

        catalog: list[dict[str, Any]] = []
        for entry in resp.data:
            parsed = parse_hibp_catalog_entry(entry)
            if parsed is not None:
                catalog.append(parsed)

        if catalog:
            self.cache.set_catalog(self.catalog_name, catalog)
        return catalog, "ok"

    def fetch_single_breach(self, breach_name: str) -> dict[str, Any] | None:
        """Opcjonalny fallback `/api/v3/breach/{name}`, gdy incydentu brak w cache."""
        if self.halted_reason:
            return None
        cleaned = breach_name.strip()
        if not cleaned:
            return None

        cache_key = f"single:{cleaned.lower()}"
        if self.options.use_cache:
            cached = self.cache.get_response(self.name, cache_key, self.options.catalog_ttl_seconds)
            if cached is not None:
                return None if cached.get("_not_found") else cached

        url = f"{HIBP_CATALOG_BASE}/breach/{urllib.parse.quote(cleaned, safe='')}"
        resp = self.http.get_json(
            self.name,
            url,
            min_interval=self.options.hibp_interval,
        )
        if resp.status_code is not None:
            self.cache.record_request(self.name)

        if resp.rate_limited:
            self.halted_reason = "HIBP zwrócił HTTP 429 — wstrzymano dalsze zapytania."
            return None

        if resp.status_code == 404:
            self.cache.set_response(self.name, cache_key, {"_not_found": True})
            return None

        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return None

        parsed = parse_hibp_catalog_entry(resp.data)
        if parsed is not None:
            self.cache.set_response(self.name, cache_key, parsed)
        return parsed
