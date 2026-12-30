"""Dostawcy kategorii B: wycieki danych, infostealery i pastes (bez haseł!)."""

from __future__ import annotations

import base64
import urllib.parse
from typing import Any

from namesur.domains import ALL_PUBLIC_EMAIL_DOMAINS
from namesur.free_apis.cache import FreeApiCache
from namesur.free_apis.http_client import FreeApiHttpClient
from namesur.free_apis.keys import KeyStore
from namesur.free_apis.providers_core_serp import _check_cache_and_quota, _store_cache
from namesur.free_apis.registry import API_REGISTRY

_SENSITIVE_KEY_TOKENS = ("password", "pass", "pwd", "hash", "sha1", "sha256", "md5", "plaintext", "cleartext", "secret")


def _strip_sensitive_fields(obj: Any) -> Any:
    """Rekurencyjnie usuwa z odpowiedzi pola mogące zawierać hasła lub hashe haseł."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if any(tok in kl for tok in _SENSITIVE_KEY_TOKENS):
                continue
            cleaned[k] = _strip_sensitive_fields(v)
        return cleaned
    if isinstance(obj, list):
        return [_strip_sensitive_fields(item) for item in obj]
    return obj


class HudsonRockV3Client:
    """Hudson Rock Cavalier API v3 (nagłówek `api-key`, zastępuje v2 gdy aktywny)."""

    spec_id = "hudsonrock_v3"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def _headers(self) -> dict[str, str]:
        return {"api-key": str(self.keys.get("HUDSONROCK_API_KEY"))}

    def search_emails(self, emails: list[str]) -> dict[str, Any]:
        norm = sorted({e.strip().lower() for e in emails if e.strip()})
        if not norm:
            return {"provider": self.spec_id, "status": "skipped_missing_input", "from_cache": False, "credits_used": 0.0}

        cache_key = "emails:" + ",".join(norm)
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        resp = self.http.post_json(
            self.spec_id,
            "https://api.hudsonrock.com/json/v3/search-by-login/emails",
            {"emails": norm},
            headers=self._headers(),
            min_interval=spec.min_interval,
        )
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        cleaned = _strip_sensitive_fields(resp.data)
        hits: dict[str, dict[str, Any]] = {}
        raw_stealers = cleaned.get("stealers") or cleaned.get("results") or []
        if isinstance(raw_stealers, list):
            for entry in raw_stealers:
                if not isinstance(entry, dict):
                    continue
                em = str(entry.get("email") or entry.get("username") or "").strip().lower()
                if em:
                    hits[em] = {
                        "stealer_family": entry.get("stealer_family") or entry.get("malware_family") or "",
                        "date_compromised": entry.get("date_compromised") or "",
                        "computer_name": entry.get("computer_name") or "",
                        "total_corporate_services": entry.get("total_corporate_services"),
                        "total_user_services": entry.get("total_user_services"),
                    }
        payload = {
            "provider": self.spec_id,
            "status": "hit" if hits else "not_found",
            "hits": hits,
            "total": len(hits),
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)

    def search_domain(self, domain: str) -> dict[str, Any]:
        d = domain.strip().lower()
        if not d or d in ALL_PUBLIC_EMAIL_DOMAINS:
            return {"provider": self.spec_id, "status": "skipped_public_domain", "domain": d, "from_cache": False, "credits_used": 0.0}

        cache_key = f"domain:{d}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        resp = self.http.post_json(
            self.spec_id,
            "https://api.hudsonrock.com/json/v3/search-by-domain",
            {"domains": [d]},
            headers=self._headers(),
            min_interval=spec.min_interval,
        )
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        cleaned = _strip_sensitive_fields(resp.data)
        has_hit = bool(cleaned.get("employees") or cleaned.get("users") or cleaned.get("stealers") or cleaned.get("total"))
        payload = {
            "provider": self.spec_id,
            "status": "hit" if has_hit else "not_found",
            "domain": d,
            "summary": {
                "employees": cleaned.get("employees"),
                "users": cleaned.get("users"),
                "total": cleaned.get("total"),
            },
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class EnzoicClient:
    """Enzoic Exposures API (HTTP Basic `key:secret`, bez Cleartext Credentials!)."""

    spec_id = "enzoic"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def _headers(self) -> dict[str, str]:
        token = f"{self.keys.get('ENZOIC_API_KEY')}:{self.keys.get('ENZOIC_API_SECRET')}".encode("utf-8")
        return {"Authorization": "Basic " + base64.b64encode(token).decode("ascii")}

    def check_email(self, email: str) -> dict[str, Any]:
        norm = email.strip().lower()
        cache_key = f"exp:{norm}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        url = "https://api.enzoic.com/v1/exposures-for-usernames?usernames=" + urllib.parse.quote(norm)
        resp = self.http.get_json(self.spec_id, url, headers=self._headers(), min_interval=spec.min_interval)
        if resp.status_code == 404:
            payload = {"provider": self.spec_id, "status": "not_found", "email": norm, "exposures": []}
            return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        cleaned = _strip_sensitive_fields(resp.data)
        exposures = cleaned.get("exposures") or []
        names = [str(x.get("title") or x.get("name") or x) if isinstance(x, dict) else str(x) for x in exposures]
        payload = {
            "provider": self.spec_id,
            "status": "hit" if names else "not_found",
            "email": norm,
            "exposures": names[:25],
            "count": int(cleaned.get("count") or len(names)),
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class RansomwareLiveClient:
    """Ransomware.live PRO API — WYŁĄCZNIE dla domen firmowych/własnych."""

    spec_id = "ransomware_live"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def check_domain(self, domain: str) -> dict[str, Any]:
        d = domain.strip().lower()
        if not d or d in ALL_PUBLIC_EMAIL_DOMAINS:
            return {"provider": self.spec_id, "status": "skipped_public_domain", "domain": d, "from_cache": False, "credits_used": 0.0}

        cache_key = f"victim:{d}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        url = "https://api-pro.ransomware.live/victims?search=" + urllib.parse.quote(d)
        resp = self.http.get_json(
            self.spec_id,
            url,
            headers={"X-API-KEY": str(self.keys.get("RANSOMWARE_LIVE_API_KEY"))},
            min_interval=spec.min_interval,
        )
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or resp.data is None:
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        raw_list = resp.data if isinstance(resp.data, list) else (resp.data.get("victims") or [])
        victims = [
            {
                "victim": str(v.get("victim") or v.get("post_title") or ""),
                "group": str(v.get("group") or v.get("group_name") or ""),
                "attackdate": str(v.get("attackdate") or v.get("discovered") or ""),
                "website": str(v.get("website") or ""),
            }
            for v in raw_list[:10]
            if isinstance(v, dict)
        ]
        payload = {
            "provider": self.spec_id,
            "status": "hit" if victims else "not_found",
            "domain": d,
            "victims": victims,
            "count": len(victims),
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class LeakLookupClient:
    """Leak-Lookup Public API (10/dzień, 5/min; puste tablice `[]` = trafienie!)."""

    spec_id = "leak_lookup"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def search_email(self, email: str) -> dict[str, Any]:
        norm = email.strip().lower()
        cache_key = f"email:{norm}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        form = urllib.parse.urlencode(
            {
                "key": str(self.keys.get("LEAK_LOOKUP_API_KEY")),
                "type": "email_address",
                "query": norm,
            }
        ).encode("utf-8")
        resp = self.http.request(
            self.spec_id,
            "POST",
            "https://leak-lookup.com/api/search",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=form,
            min_interval=spec.min_interval,
        )
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        if str(resp.data.get("error")).lower() == "true":
            return {"provider": self.spec_id, "status": "error", "error": str(resp.data.get("message") or "Leak-Lookup error"), "from_cache": False, "credits_used": 0.0}

        # Kluczowy szczegół: klucz publiczny zwraca {"error": "false", "message": {"nazwabazy": []}}
        # Sama obecność nazwy bazy (nawet z pustą listą []) oznacza trafienie!
        msg = resp.data.get("message")
        breaches: list[str] = []
        if isinstance(msg, dict):
            breaches = [str(name) for name in msg.keys() if str(name).strip()]
        elif isinstance(msg, list):
            breaches = [str(x) for x in msg if x]

        payload = {
            "provider": self.spec_id,
            "status": "hit" if breaches else "not_found",
            "email": norm,
            "breaches": breaches[:30],
            "count": len(breaches),
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class IntelXClient:
    """Intelligence X Free (`free.intelx.io`, 2-krokowe search -> result -> terminate)."""

    spec_id = "intelx"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def _headers(self) -> dict[str, str]:
        return {"x-key": str(self.keys.get("INTELX_API_KEY"))}

    def search_term(self, term: str, max_results: int = 10) -> dict[str, Any]:
        norm = term.strip().lower()
        cache_key = f"term:{norm}:{max_results}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        # Krok 1: start wyszukiwania
        start_resp = self.http.post_json(
            self.spec_id,
            "https://free.intelx.io/intelligent/search",
            {"term": norm, "maxresults": max_results, "media": 0, "sort": 2, "terminate": []},
            headers=self._headers(),
            min_interval=spec.min_interval,
        )
        if start_resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": start_resp.error, "from_cache": False, "credits_used": 0.0}
        if start_resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": start_resp.error, "from_cache": False, "credits_used": 0.0}
        if start_resp.status_code != 200 or not isinstance(start_resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": start_resp.error or f"HTTP {start_resp.status_code}", "from_cache": False, "credits_used": 0.0}

        search_id = str(start_resp.data.get("id") or "").strip()
        if not search_id:
            return {"provider": self.spec_id, "status": "error", "error": "Brak search id w odpowiedzi IntelX.", "from_cache": False, "credits_used": 0.0}

        # Krok 2: pobranie wyników (pastes/archiwa/WHOIS — wycieki są zablokowane na Free)
        res_url = f"https://free.intelx.io/intelligent/search/result?id={urllib.parse.quote(search_id)}&limit={max_results}"
        res_resp = self.http.get_json(self.spec_id, res_url, headers=self._headers(), min_interval=0.4)

        # Sprzątanie sesji wyszukiwania (bez dodatkowego obciążenia budżetu)
        term_url = f"https://free.intelx.io/intelligent/search/terminate?id={urllib.parse.quote(search_id)}"
        self.http.get_json(self.spec_id, term_url, headers=self._headers(), min_interval=0.1)

        if res_resp.status_code != 200 or not isinstance(res_resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": res_resp.error or f"HTTP {res_resp.status_code}", "from_cache": False, "credits_used": 1.0}

        records = res_resp.data.get("records") or []
        items = [
            {
                "name": str(r.get("name") or ""),
                "bucket": str(r.get("bucket") or ""),
                "date": str(r.get("date") or ""),
                "media": r.get("mediah") or r.get("media") or "",
            }
            for r in records[:max_results]
            if isinstance(r, dict)
        ]
        payload = {
            "provider": self.spec_id,
            "status": "hit" if items else "not_found",
            "term": norm,
            "records": items,
            "count": len(items),
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class BreachDirectoryClient:
    """BreachDirectory przez RapidAPI (10/mies. — surowo usuwa hasła i hashe!)."""

    spec_id = "breachdirectory"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def search_email(self, email: str) -> dict[str, Any]:
        norm = email.strip().lower()
        cache_key = f"email:{norm}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        url = "https://breachdirectory.p.rapidapi.com/?func=auto&term=" + urllib.parse.quote(norm)
        headers = {
            "X-RapidAPI-Key": str(self.keys.get("BREACHDIRECTORY_RAPIDAPI_KEY")),
            "X-RapidAPI-Host": "breachdirectory.p.rapidapi.com",
        }
        resp = self.http.get_json(self.spec_id, url, headers=headers, min_interval=spec.min_interval)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        # BEZPIECZEŃSTWO: natychmiast usuwamy wszelkie hasła/hashe (`password`, `sha1`, `hash`).
        cleaned = _strip_sensitive_fields(resp.data)
        found = int(cleaned.get("found") or 0)
        raw_results = cleaned.get("result") or []
        sources: dict[str, None] = {}
        has_password_flag = False
        if isinstance(raw_results, list):
            for entry in raw_results:
                if not isinstance(entry, dict):
                    continue
                if entry.get("has_password"):
                    has_password_flag = True
                for src in entry.get("sources") or []:
                    if isinstance(src, str) and src.strip():
                        sources.setdefault(src.strip(), None)

        payload = {
            "provider": self.spec_id,
            "status": "hit" if (found > 0 or sources) else "not_found",
            "email": norm,
            "found": found,
            "sources": list(sources.keys())[:20],
            "has_password_exposure": has_password_flag,
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)
