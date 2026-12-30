"""Dostawcy kategorii C: reputacja, B2B email finder, dostarczalność i enrichment."""

from __future__ import annotations

import time
import urllib.parse
from typing import Any

from namesur.domains import ALL_PUBLIC_EMAIL_DOMAINS
from namesur.free_apis.cache import FreeApiCache
from namesur.free_apis.http_client import FreeApiHttpClient
from namesur.free_apis.keys import KeyStore
from namesur.free_apis.providers_core_serp import _check_cache_and_quota, _store_cache
from namesur.free_apis.registry import API_REGISTRY


def _is_corporate_domain(domain: str) -> bool:
    d = domain.strip().lower()
    return bool(d) and d not in ALL_PUBLIC_EMAIL_DOMAINS


class EmailRepClient:
    """EmailRep.io Community (250/mies., nagłówek `Key`)."""

    spec_id = "emailrep"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def check(self, email: str) -> dict[str, Any]:
        norm = email.strip().lower()
        cache_key = f"rep:{norm}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        url = f"https://emailrep.io/{urllib.parse.quote(norm)}"
        resp = self.http.get_json(
            self.spec_id,
            url,
            headers={"Key": str(self.keys.get("EMAILREP_API_KEY"))},
            min_interval=spec.min_interval,
        )
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        details = resp.data.get("details") if isinstance(resp.data.get("details"), dict) else {}
        rep = str(resp.data.get("reputation") or "")
        credentials_leaked = bool(details.get("credentials_leaked"))
        data_breach = bool(details.get("data_breach"))
        profiles = details.get("profiles") if isinstance(details.get("profiles"), list) else []
        payload = {
            "provider": self.spec_id,
            "status": "hit" if (data_breach or credentials_leaked or profiles or rep in {"high", "medium"}) else "not_found",
            "email": norm,
            "reputation": rep,
            "suspicious": bool(resp.data.get("suspicious")),
            "references": int(resp.data.get("references") or 0),
            "data_breach": data_breach,
            "credentials_leaked": credentials_leaked,
            "deliverable": details.get("deliverable"),
            "profiles": [str(p) for p in profiles[:15]],
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class AbstractEmailClient:
    """Abstract API Email Reputation/Validation (pula jednorazowa 100 zapytań!)."""

    spec_id = "abstract_email"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def check(self, email: str) -> dict[str, Any]:
        norm = email.strip().lower()
        cache_key = f"abs:{norm}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        params = urllib.parse.urlencode(
            {
                "api_key": str(self.keys.get("ABSTRACT_EMAIL_API_KEY")),
                "email": norm,
            }
        )
        url = f"https://emailreputation.abstractapi.com/v1/?{params}"
        resp = self.http.get_json(self.spec_id, url, min_interval=spec.min_interval)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        d = resp.data
        deliv = d.get("email_deliverability") if isinstance(d.get("email_deliverability"), dict) else {}
        quality = d.get("email_quality") if isinstance(d.get("email_quality"), dict) else {}
        breaches = d.get("email_breaches") if isinstance(d.get("email_breaches"), dict) else {}
        deliverability = str(deliv.get("status") or d.get("deliverability") or "").lower()
        catch_all = bool(quality.get("is_catchall") or (d.get("is_catchall_email") or {}).get("value"))
        breach_count = int(breaches.get("total_breaches") or 0)
        payload = {
            "provider": self.spec_id,
            "status": "hit" if (deliverability == "deliverable" or breach_count > 0) else "not_found",
            "email": norm,
            "deliverability": deliverability,
            "catch_all": catch_all,
            "total_breaches": breach_count,
            "is_disposable": bool(quality.get("is_disposable")),
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class HunterClient:
    """Hunter.io (50/mies., email-finder i domain-search tylko dla domen firmowych)."""

    spec_id = "hunter"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def find_email(self, domain: str, first_name: str, last_name: str) -> dict[str, Any]:
        d = domain.strip().lower()
        if not _is_corporate_domain(d):
            return {"provider": self.spec_id, "status": "skipped_public_domain", "domain": d, "from_cache": False, "credits_used": 0.0}
        cache_key = f"find:{d}:{first_name.lower()}:{last_name.lower()}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        params = urllib.parse.urlencode(
            {
                "domain": d,
                "first_name": first_name,
                "last_name": last_name,
                "api_key": str(self.keys.get("HUNTER_API_KEY")),
            }
        )
        resp = self.http.get_json(self.spec_id, f"https://api.hunter.io/v2/email-finder?{params}", min_interval=spec.min_interval)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        inner = resp.data.get("data") if isinstance(resp.data.get("data"), dict) else {}
        found_email = str(inner.get("email") or "").strip().lower()
        payload = {
            "provider": self.spec_id,
            "status": "hit" if found_email else "not_found",
            "domain": d,
            "email": found_email,
            "score": inner.get("score"),
            "position": inner.get("position") or "",
            "pattern": inner.get("pattern") or "",
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)

    def domain_search(self, domain: str) -> dict[str, Any]:
        d = domain.strip().lower()
        if not _is_corporate_domain(d):
            return {"provider": self.spec_id, "status": "skipped_public_domain", "domain": d, "from_cache": False, "credits_used": 0.0}
        cache_key = f"dom:{d}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        params = urllib.parse.urlencode({"domain": d, "api_key": str(self.keys.get("HUNTER_API_KEY"))})
        resp = self.http.get_json(self.spec_id, f"https://api.hunter.io/v2/domain-search?{params}", min_interval=spec.min_interval)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        inner = resp.data.get("data") if isinstance(resp.data.get("data"), dict) else {}
        pattern = str(inner.get("pattern") or "")
        emails = [str(e.get("value") or "").lower() for e in (inner.get("emails") or []) if isinstance(e, dict) and e.get("value")]
        payload = {
            "provider": self.spec_id,
            "status": "hit" if (pattern or emails) else "not_found",
            "domain": d,
            "pattern": pattern,
            "accept_all": bool(inner.get("accept_all")),
            "emails": emails[:10],
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class SnovClient:
    """Snov.io (OAuth 2.0 `client_credentials`, 50/mies., tylko domeny firmowe)."""

    spec_id = "snov"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache
        self._token: str | None = None
        self._token_expires_at: float = 0.0

    def _get_token(self) -> tuple[str | None, str]:
        if self._token and time.monotonic() < self._token_expires_at:
            return self._token, ""
        resp = self.http.post_json(
            self.spec_id,
            "https://api.snov.io/v1/oauth/access_token",
            {
                "grant_type": "client_credentials",
                "client_id": str(self.keys.get("SNOV_CLIENT_ID")),
                "client_secret": str(self.keys.get("SNOV_CLIENT_SECRET")),
            },
            min_interval=0.3,
        )
        if resp.status_code != 200 or not isinstance(resp.data, dict) or not resp.data.get("access_token"):
            return None, resp.error or f"OAuth error HTTP {resp.status_code}"
        self._token = str(resp.data["access_token"])
        expires_in = int(resp.data.get("expires_in") or 3600)
        self._token_expires_at = time.monotonic() + max(60, expires_in - 60)
        return self._token, ""

    def find_email(self, domain: str, first_name: str, last_name: str) -> dict[str, Any]:
        d = domain.strip().lower()
        if not _is_corporate_domain(d):
            return {"provider": self.spec_id, "status": "skipped_public_domain", "domain": d, "from_cache": False, "credits_used": 0.0}
        cache_key = f"find:{d}:{first_name.lower()}:{last_name.lower()}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        token, err = self._get_token()
        if not token:
            return {"provider": self.spec_id, "status": "auth_error", "error": err, "from_cache": False, "credits_used": 0.0}

        spec = API_REGISTRY[self.spec_id]
        resp = self.http.post_json(
            self.spec_id,
            "https://api.snov.io/v2/emails-by-domain-by-name/start",
            {"rows": [{"first_name": first_name, "last_name": last_name, "domain": d}]},
            headers={"Authorization": f"Bearer {token}"},
            min_interval=spec.min_interval,
        )
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code not in (200, 202) or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        data = resp.data.get("data") or resp.data
        emails: list[str] = []
        if isinstance(data, dict):
            for row in data.get("emails") or []:
                if isinstance(row, dict) and row.get("email"):
                    emails.append(str(row["email"]).lower())
            if data.get("email"):
                emails.append(str(data["email"]).lower())
        payload = {
            "provider": self.spec_id,
            "status": "hit" if emails else "not_found",
            "domain": d,
            "emails": list(dict.fromkeys(emails)),
            "task_hash": (data.get("task_hash") if isinstance(data, dict) else "") or "",
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class TombaClient:
    """Tomba.io (25/30 dni, `X-Tomba-Key` + `X-Tomba-Secret`, tylko domeny firmowe)."""

    spec_id = "tomba"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def _headers(self) -> dict[str, str]:
        return {
            "X-Tomba-Key": str(self.keys.get("TOMBA_API_KEY")),
            "X-Tomba-Secret": str(self.keys.get("TOMBA_API_SECRET")),
        }

    def find_email(self, domain: str, first_name: str, last_name: str) -> dict[str, Any]:
        d = domain.strip().lower()
        if not _is_corporate_domain(d):
            return {"provider": self.spec_id, "status": "skipped_public_domain", "domain": d, "from_cache": False, "credits_used": 0.0}
        cache_key = f"find:{d}:{first_name.lower()}:{last_name.lower()}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        params = urllib.parse.urlencode({"domain": d, "first_name": first_name, "last_name": last_name})
        resp = self.http.get_json(self.spec_id, f"https://api.tomba.io/v1/email-finder?{params}", headers=self._headers(), min_interval=spec.min_interval)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        inner = resp.data.get("data") if isinstance(resp.data.get("data"), dict) else {}
        found_email = str(inner.get("email") or "").strip().lower()
        payload = {
            "provider": self.spec_id,
            "status": "hit" if found_email else "not_found",
            "domain": d,
            "email": found_email,
            "score": inner.get("score"),
            "position": inner.get("position") or "",
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class ZeroBounceClient:
    """ZeroBounce (100/mies., weryfikacja SMTP + catch-all)."""

    spec_id = "zerobounce"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def verify(self, email: str) -> dict[str, Any]:
        norm = email.strip().lower()
        cache_key = f"ver:{norm}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        params = urllib.parse.urlencode({"api_key": str(self.keys.get("ZEROBOUNCE_API_KEY")), "email": norm})
        resp = self.http.get_json(self.spec_id, f"https://api.zerobounce.net/v2/validate?{params}", min_interval=spec.min_interval)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        zb_status = str(resp.data.get("status") or "").lower()
        payload = {
            "provider": self.spec_id,
            "status": "hit" if zb_status == "valid" else "not_found",
            "email": norm,
            "deliverability": zb_status,
            "sub_status": str(resp.data.get("sub_status") or ""),
            "catch_all": zb_status == "catch-all",
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class BouncerClient:
    """Bouncer (100/mies., nagłówek `x-api-key`)."""

    spec_id = "bouncer"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def verify(self, email: str) -> dict[str, Any]:
        norm = email.strip().lower()
        cache_key = f"ver:{norm}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        url = "https://api.usebouncer.com/v1.1/email/verify?email=" + urllib.parse.quote(norm)
        resp = self.http.get_json(self.spec_id, url, headers={"x-api-key": str(self.keys.get("BOUNCER_API_KEY"))}, min_interval=spec.min_interval)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        raw_status = str(resp.data.get("status") or "").lower()
        mapped = "valid" if raw_status == "deliverable" else ("invalid" if raw_status == "undeliverable" else raw_status)
        dom = resp.data.get("domain") if isinstance(resp.data.get("domain"), dict) else {}
        catch_all = bool(dom.get("acceptAll") == "yes" or raw_status == "risky")
        payload = {
            "provider": self.spec_id,
            "status": "hit" if mapped == "valid" else "not_found",
            "email": norm,
            "deliverability": mapped,
            "catch_all": catch_all,
            "reason": str(resp.data.get("reason") or ""),
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class MailboxlayerClient:
    """Mailboxlayer (APILayer, 100/mies.)."""

    spec_id = "mailboxlayer"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def verify(self, email: str) -> dict[str, Any]:
        norm = email.strip().lower()
        cache_key = f"ver:{norm}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        params = urllib.parse.urlencode(
            {
                "access_key": str(self.keys.get("MAILBOXLAYER_API_KEY")),
                "email": norm,
                "smtp": 1,
                "format": 1,
            }
        )
        resp = self.http.get_json(self.spec_id, f"https://api.apilayer.net/mailboxlayer/api/check?{params}", min_interval=spec.min_interval)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        if isinstance(resp.data.get("error"), dict):
            return {"provider": self.spec_id, "status": "error", "error": str(resp.data["error"].get("info") or "Mailboxlayer error"), "from_cache": False, "credits_used": 0.0}

        smtp_ok = bool(resp.data.get("smtp_check"))
        catch_all = bool(resp.data.get("catch_all"))
        mapped = "catch-all" if catch_all else ("valid" if smtp_ok else "invalid")
        payload = {
            "provider": self.spec_id,
            "status": "hit" if smtp_ok else "not_found",
            "email": norm,
            "deliverability": mapped,
            "catch_all": catch_all,
            "score": resp.data.get("score"),
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class PDLClient:
    """People Data Labs Free (100/mies., e-maile obfuskowane — tylko bool istnienia!)."""

    spec_id = "pdl"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def enrich(self, *, email: str | None = None, first_name: str = "", last_name: str = "", company: str = "") -> dict[str, Any]:
        params: dict[str, str] = {}
        if email:
            params["email"] = email.strip().lower()
        else:
            if first_name:
                params["first_name"] = first_name
            if last_name:
                params["last_name"] = last_name
            if company:
                params["company"] = company
        if not params:
            return {"provider": self.spec_id, "status": "skipped_missing_input", "from_cache": False, "credits_used": 0.0}

        cache_key = "enr:" + urllib.parse.urlencode(sorted(params.items()))
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        url = "https://api.peopledatalabs.com/v5/person/enrich?" + urllib.parse.urlencode(params)
        resp = self.http.get_json(self.spec_id, url, headers={"X-Api-Key": str(self.keys.get("PDL_API_KEY"))}, min_interval=spec.min_interval)
        if resp.status_code == 404:
            payload = {"provider": self.spec_id, "status": "not_found", "email_exists": False}
            return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        d = resp.data.get("data") if isinstance(resp.data.get("data"), dict) else {}
        # Plan Free obfuskuje e-maile jako True/False!
        raw_work = d.get("work_email")
        raw_personal = d.get("personal_emails")
        email_exists = bool(raw_work is True or raw_personal is True or (isinstance(raw_personal, list) and bool(raw_personal)))
        payload = {
            "provider": self.spec_id,
            "status": "hit" if (email_exists or d.get("full_name")) else "not_found",
            "email_exists": email_exists,
            "obfuscated": isinstance(raw_work, bool) or isinstance(raw_personal, bool),
            "full_name": str(d.get("full_name") or ""),
            "job_title": str(d.get("job_title") or ""),
            "job_company_name": str(d.get("job_company_name") or ""),
            "linkedin_url": str(d.get("linkedin_url") or ""),
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class ApolloClient:
    """Apollo.io (~75/mies., część endpointów Free może zwracać 403 -> `plan_restricted`)."""

    spec_id = "apollo"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def match_person(self, first_name: str, last_name: str, domain: str) -> dict[str, Any]:
        d = domain.strip().lower()
        if not _is_corporate_domain(d):
            return {"provider": self.spec_id, "status": "skipped_public_domain", "domain": d, "from_cache": False, "credits_used": 0.0}
        cache_key = f"match:{d}:{first_name.lower()}:{last_name.lower()}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        resp = self.http.post_json(
            self.spec_id,
            "https://api.apollo.io/api/v1/people/match",
            {"first_name": first_name, "last_name": last_name, "domain": d},
            headers={"X-Api-Key": str(self.keys.get("APOLLO_API_KEY"))},
            min_interval=spec.min_interval,
        )
        if resp.status_code == 403:
            return {"provider": self.spec_id, "status": "plan_restricted", "error": "Apollo Free API ograniczyło dostęp (HTTP 403).", "from_cache": False, "credits_used": 0.0}
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        person = resp.data.get("person") if isinstance(resp.data.get("person"), dict) else {}
        found_email = str(person.get("email") or "").strip().lower()
        payload = {
            "provider": self.spec_id,
            "status": "hit" if found_email else "not_found",
            "domain": d,
            "email": found_email,
            "name": str(person.get("name") or ""),
            "title": str(person.get("title") or ""),
            "linkedin_url": str(person.get("linkedin_url") or ""),
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class LushaClient:
    """Lusha (40/mies., B2B lookup dla firmowych domen)."""

    spec_id = "lusha"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def lookup(self, first_name: str, last_name: str, company_domain: str) -> dict[str, Any]:
        d = company_domain.strip().lower()
        if not _is_corporate_domain(d):
            return {"provider": self.spec_id, "status": "skipped_public_domain", "domain": d, "from_cache": False, "credits_used": 0.0}
        cache_key = f"lu:{d}:{first_name.lower()}:{last_name.lower()}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        params = urllib.parse.urlencode({"firstName": first_name, "lastName": last_name, "companyDomain": d})
        resp = self.http.get_json(
            self.spec_id,
            f"https://api.lusha.com/v2/person?{params}",
            headers={"api_key": str(self.keys.get("LUSHA_API_KEY"))},
            min_interval=spec.min_interval,
        )
        if resp.status_code == 403:
            return {"provider": self.spec_id, "status": "plan_restricted", "error": "Lusha API ograniczyło dostęp (HTTP 403).", "from_cache": False, "credits_used": 0.0}
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        emails = [
            str(e.get("email") or "").lower()
            for e in (resp.data.get("emailAddresses") or [])
            if isinstance(e, dict) and e.get("email")
        ]
        payload = {
            "provider": self.spec_id,
            "status": "hit" if emails else "not_found",
            "domain": d,
            "emails": emails,
            "full_name": str(resp.data.get("fullName") or ""),
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class RocketReachClient:
    """RocketReach (nagłówek `Api-Key`, skrajnie mała jednorazowa pula ~5 lookupów!)."""

    spec_id = "rocketreach"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def lookup(self, name: str, current_employer: str) -> dict[str, Any]:
        cache_key = f"rr:{name.strip().lower()}:{current_employer.strip().lower()}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        params = urllib.parse.urlencode({"name": name.strip(), "current_employer": current_employer.strip()})
        # UWAGA: RocketReach wymaga nagłówka `Api-Key` (nie `X-Api-Key`).
        resp = self.http.get_json(
            self.spec_id,
            f"https://api.rocketreach.co/api/v2/person/lookup?{params}",
            headers={"Api-Key": str(self.keys.get("ROCKETREACH_API_KEY"))},
            min_interval=spec.min_interval,
        )
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        emails = [
            str(e.get("email") or "").lower()
            for e in (resp.data.get("emails") or [])
            if isinstance(e, dict) and e.get("email")
        ]
        payload = {
            "provider": self.spec_id,
            "status": "hit" if emails else "not_found",
            "emails": emails,
            "name": str(resp.data.get("name") or ""),
            "current_title": str(resp.data.get("current_title") or ""),
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)
