"""Dostawcy kategorii A (turbodoładowanie API) oraz D (dorking / SERP API)."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from namesur.free_apis.cache import FreeApiCache
from namesur.free_apis.http_client import FreeApiHttpClient
from namesur.free_apis.keys import KeyStore
from namesur.free_apis.registry import API_REGISTRY

_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")
_SOCIAL_URL_RE = re.compile(
    r"https?://(?:www\.)?"
    r"(?:github\.com|gitlab\.com|linkedin\.com/in|x\.com|twitter\.com|keybase\.io|stackoverflow\.com/users)"
    r"/[^\s\"'<>)]+",
    re.IGNORECASE,
)
_NOREPLY_SUFFIXES = ("@users.noreply.github.com", "@noreply.github.com")


def _is_noreply_email(email: str) -> bool:
    low = email.strip().lower()
    return low.endswith(_NOREPLY_SUFFIXES) or "noreply" in low.split("@")[0]


def extract_dorking_artifacts(results: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Wyciąga z fragmentów SERP publiczne e-maile, profile społecznościowe i domeny."""
    emails: dict[str, None] = {}
    profiles: dict[str, None] = {}
    domains: dict[str, None] = {}

    for item in results:
        if not isinstance(item, dict):
            continue
        blob = " ".join(
            str(item.get(k) or "")
            for k in ("title", "snippet", "content", "description", "url", "link")
        )
        for em in _EMAIL_RE.findall(blob):
            low = em.lower().strip(".,;:")
            if not _is_noreply_email(low):
                emails.setdefault(low, None)
        for url in _SOCIAL_URL_RE.findall(blob):
            profiles.setdefault(url.rstrip(".,;:"), None)
        raw_url = str(item.get("url") or item.get("link") or "").strip()
        if raw_url:
            parsed = urllib.parse.urlparse(raw_url)
            host = (parsed.hostname or "").lower().removeprefix("www.")
            if host and "." in host:
                domains.setdefault(host, None)

    return {
        "emails": list(emails.keys()),
        "profiles": list(profiles.keys()),
        "domains": list(domains.keys()),
    }


def _check_cache_and_quota(
    spec_id: str,
    cache_key: str,
    cache: FreeApiCache | None,
    use_cache: bool,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    spec = API_REGISTRY[spec_id]
    if cache and use_cache:
        cached = cache.get(spec_id, cache_key, spec.cache_ttl_seconds)
        if cached is not None:
            out = dict(cached)
            out["from_cache"] = True
            out["credits_used"] = 0.0
            return out, None
    if cache:
        ok, msg = cache.has_quota(spec)
        if not ok:
            return None, {
                "provider": spec_id,
                "status": "quota_exhausted",
                "error": msg,
                "from_cache": False,
                "credits_used": 0.0,
            }
    return None, None


def _store_cache(
    spec_id: str,
    cache_key: str,
    payload: dict[str, Any],
    cache: FreeApiCache | None,
    *,
    record_credit: float = 1.0,
    cacheable: bool = True,
) -> dict[str, Any]:
    if cache:
        if record_credit > 0:
            cache.record_usage(spec_id, credits=record_credit)
        if cacheable:
            to_save = dict(payload)
            to_save.pop("from_cache", None)
            to_save.pop("credits_used", None)
            cache.set(spec_id, cache_key, to_save)
    payload["from_cache"] = False
    payload["credits_used"] = record_credit
    return payload


# ── Kategoria A: Turbodoładowanie API już używanych ──────────────────────────


class GitHubPatClient:
    """GitHub REST + /search/code + GraphQL (wymaga GITHUB_TOKEN)."""

    spec_id = "github"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.keys.get('GITHUB_TOKEN')}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def search_code_emails(self, query: str) -> dict[str, Any]:
        """Szuka publicznych wzmianek w kodzie, filtrując adresy `noreply`."""
        cache_key = f"code:{query.strip().lower()}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        url = "https://api.github.com/search/code?per_page=10&q=" + urllib.parse.quote(query)
        resp = self.http.get_json(self.spec_id, url, headers=self._headers(), min_interval=max(spec.min_interval, 6.2))
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        items = resp.data.get("items") or []
        found_emails: dict[str, None] = {}
        repos: dict[str, None] = {}
        for item in items:
            if not isinstance(item, dict):
                continue
            repo = item.get("repository") or {}
            full_name = str(repo.get("full_name") or "")
            if full_name:
                repos.setdefault(full_name, None)
            for key in ("name", "path", "html_url"):
                for em in _EMAIL_RE.findall(str(item.get(key) or "")):
                    if not _is_noreply_email(em):
                        found_emails.setdefault(em.lower(), None)

        status = "hit" if (items or found_emails) else "not_found"
        payload: dict[str, Any] = {
            "provider": self.spec_id,
            "status": status,
            "total_count": int(resp.data.get("total_count") or 0),
            "repos": list(repos.keys())[:10],
            "found_emails": list(found_emails.keys()),
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)

    def fetch_user_graphql(self, login: str) -> dict[str, Any]:
        """Pobiera rozszerzone metadane profilu użytkownika przez GraphQL."""
        norm = login.strip().lower()
        cache_key = f"gql:{norm}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        gql_query = (
            "query($login:String!){user(login:$login){"
            "login name email company location websiteUrl bio createdAt "
            "twitterUsername socialAccounts(first:10){nodes{provider url}}"
            "}}"
        )
        resp = self.http.post_json(
            self.spec_id,
            "https://api.github.com/graphql",
            {"query": gql_query, "variables": {"login": login.strip()}},
            headers=self._headers(),
            min_interval=spec.min_interval,
        )
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        user = ((resp.data.get("data") or {}).get("user")) if isinstance(resp.data.get("data"), dict) else None
        if not isinstance(user, dict):
            payload = {"provider": self.spec_id, "status": "not_found", "profile": None}
            return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)

        email = str(user.get("email") or "").strip().lower()
        if email and _is_noreply_email(email):
            email = ""
        social_nodes = ((user.get("socialAccounts") or {}).get("nodes")) or []
        socials = [
            {"provider": str(n.get("provider") or ""), "url": str(n.get("url") or "")}
            for n in social_nodes
            if isinstance(n, dict) and n.get("url")
        ]
        payload = {
            "provider": self.spec_id,
            "status": "hit",
            "profile": {
                "login": user.get("login") or "",
                "name": user.get("name") or "",
                "email": email,
                "company": user.get("company") or "",
                "location": user.get("location") or "",
                "website": user.get("websiteUrl") or "",
                "bio": user.get("bio") or "",
                "created_at": user.get("createdAt") or "",
                "twitter": user.get("twitterUsername") or "",
                "socials": socials,
            },
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class GitLabPatClient:
    """GitLab REST API v4 z tokenem `PRIVATE-TOKEN` (5000 req/h)."""

    spec_id = "gitlab"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def _headers(self) -> dict[str, str]:
        return {"PRIVATE-TOKEN": str(self.keys.get("GITLAB_TOKEN"))}

    def search_users(self, query: str) -> dict[str, Any]:
        norm = query.strip().lower()
        cache_key = f"search:{norm}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        url = "https://gitlab.com/api/v4/users?per_page=10&search=" + urllib.parse.quote(query.strip())
        resp = self.http.get_json(self.spec_id, url, headers=self._headers(), min_interval=spec.min_interval)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, list):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        users = [
            {
                "id": u.get("id"),
                "username": u.get("username") or "",
                "name": u.get("name") or "",
                "web_url": u.get("web_url") or "",
                "state": u.get("state") or "",
                "public_email": (u.get("public_email") or "").lower(),
            }
            for u in resp.data
            if isinstance(u, dict)
        ]
        payload = {
            "provider": self.spec_id,
            "status": "hit" if users else "not_found",
            "users": users,
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class GravatarKeyClient:
    """Gravatar REST API v3 z kluczem Bearer (1000/h + rozszerzone pola profilu)."""

    spec_id = "gravatar"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def fetch_profile(self, email: str) -> dict[str, Any]:
        import hashlib

        # Gravatar NIE spłaszcza kropek w Gmailu/Protonie — hashujemy dokładny string!
        exact = email.strip().lower()
        sha256_hex = hashlib.sha256(exact.encode("utf-8")).hexdigest()
        cache_key = f"v3auth:{sha256_hex}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        url = f"https://api.gravatar.com/v3/profiles/{sha256_hex}"
        headers = {"Authorization": f"Bearer {self.keys.get('GRAVATAR_API_KEY')}"}
        resp = self.http.get_json(self.spec_id, url, headers=headers, min_interval=spec.min_interval)
        if resp.status_code == 404:
            payload = {"provider": self.spec_id, "status": "not_found", "email": exact, "sha256": sha256_hex}
            return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        d = resp.data
        profile = {
            "hash": d.get("hash") or sha256_hex,
            "display_name": d.get("display_name") or "",
            "first_name": d.get("first_name") or "",
            "last_name": d.get("last_name") or "",
            "profile_url": d.get("profile_url") or "",
            "location": d.get("location") or "",
            "description": d.get("description") or "",
            "company": d.get("company") or "",
            "job_title": d.get("job_title") or "",
            "registration_date": d.get("registration_date") or "",
            "last_profile_edit": d.get("last_profile_edit") or "",
            "interests": d.get("interests") if isinstance(d.get("interests"), list) else [],
            "languages": d.get("languages") if isinstance(d.get("languages"), list) else [],
            "payments": bool(d.get("payments")) if "payments" in d else False,
            "gallery_count": len(d.get("gallery") or []) if isinstance(d.get("gallery"), list) else 0,
            "number_verified_accounts": int(d.get("number_verified_accounts") or 0),
            "verified_accounts": [
                {
                    "service_type": str(acc.get("service_type") or ""),
                    "url": str(acc.get("url") or ""),
                    "service_label": str(acc.get("service_label") or ""),
                }
                for acc in (d.get("verified_accounts") or [])
                if isinstance(acc, dict)
            ],
        }
        payload = {"provider": self.spec_id, "status": "hit", "email": exact, "profile": profile}
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class StackExchangeClient:
    """Stack Exchange API v2.3 (10 000/dzień, automatyczna dekompresja gzip)."""

    spec_id = "stackexchange"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def search_users(self, inname: str, site: str = "stackoverflow") -> dict[str, Any]:
        norm = f"{site}:{inname.strip().lower()}"
        cache_key = f"users:{norm}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        params = urllib.parse.urlencode(
            {
                "inname": inname.strip(),
                "site": site,
                "pagesize": 10,
                "order": "desc",
                "sort": "reputation",
                "key": str(self.keys.get("STACKEXCHANGE_API_KEY")),
            }
        )
        url = f"https://api.stackexchange.com/2.3/users?{params}"
        resp = self.http.get_json(
            self.spec_id,
            url,
            headers={"Accept-Encoding": "gzip"},
            min_interval=spec.min_interval,
        )
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        items = resp.data.get("items") or []
        users = [
            {
                "user_id": u.get("user_id"),
                "display_name": u.get("display_name") or "",
                "location": u.get("location") or "",
                "website_url": u.get("website_url") or "",
                "link": u.get("link") or "",
                "reputation": int(u.get("reputation") or 0),
                "creation_date": u.get("creation_date"),
            }
            for u in items
            if isinstance(u, dict)
        ]
        payload = {
            "provider": self.spec_id,
            "status": "hit" if users else "not_found",
            "quota_remaining": resp.data.get("quota_remaining"),
            "users": users,
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


# ── Kategoria D: Google / Web Dorking — SERP API ─────────────────────────────


class TavilyClient:
    """Tavily Search API (1000 kredytów/mies., basic=1 kredyt)."""

    spec_id = "tavily"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def search(self, query: str, max_results: int = 8) -> dict[str, Any]:
        cache_key = f"q:{query.strip().lower()}:{max_results}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        key = str(self.keys.get("TAVILY_API_KEY"))
        resp = self.http.post_json(
            self.spec_id,
            "https://api.tavily.com/search",
            {
                "api_key": key,
                "query": query.strip(),
                "search_depth": "basic",
                "max_results": max_results,
            },
            headers={"Authorization": f"Bearer {key}"},
            min_interval=spec.min_interval,
        )
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        results = resp.data.get("results") or []
        artifacts = extract_dorking_artifacts(results)
        payload = {
            "provider": self.spec_id,
            "status": "hit" if (results or artifacts["emails"] or artifacts["profiles"]) else "not_found",
            "query": query.strip(),
            "results_count": len(results),
            "results": [
                {
                    "title": str(r.get("title") or ""),
                    "url": str(r.get("url") or ""),
                    "snippet": str(r.get("content") or "")[:300],
                }
                for r in results[:max_results]
                if isinstance(r, dict)
            ],
            "artifacts": artifacts,
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class SerpApiClient:
    """SerpApi Google Search JSON (250/mies., 50/godz.)."""

    spec_id = "serpapi"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def search(self, query: str, num: int = 10) -> dict[str, Any]:
        cache_key = f"q:{query.strip().lower()}:{num}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        params = urllib.parse.urlencode(
            {
                "engine": "google",
                "q": query.strip(),
                "num": num,
                "api_key": str(self.keys.get("SERPAPI_API_KEY")),
            }
        )
        resp = self.http.get_json(self.spec_id, f"https://serpapi.com/search.json?{params}", min_interval=spec.min_interval)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        organic = resp.data.get("organic_results") or []
        artifacts = extract_dorking_artifacts(organic)
        payload = {
            "provider": self.spec_id,
            "status": "hit" if (organic or artifacts["emails"] or artifacts["profiles"]) else "not_found",
            "query": query.strip(),
            "results_count": len(organic),
            "results": [
                {
                    "title": str(r.get("title") or ""),
                    "url": str(r.get("link") or ""),
                    "snippet": str(r.get("snippet") or "")[:300],
                }
                for r in organic[:num]
                if isinstance(r, dict)
            ],
            "artifacts": artifacts,
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class SerperClient:
    """Serper.dev Google SERP (jednorazowa pula 2500 zapytań)."""

    spec_id = "serper"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def search(self, query: str, num: int = 10) -> dict[str, Any]:
        cache_key = f"q:{query.strip().lower()}:{num}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        resp = self.http.post_json(
            self.spec_id,
            "https://google.serper.dev/search",
            {"q": query.strip(), "num": num},
            headers={"X-API-KEY": str(self.keys.get("SERPER_API_KEY"))},
            min_interval=spec.min_interval,
        )
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        organic = resp.data.get("organic") or []
        artifacts = extract_dorking_artifacts(organic)
        payload = {
            "provider": self.spec_id,
            "status": "hit" if (organic or artifacts["emails"] or artifacts["profiles"]) else "not_found",
            "query": query.strip(),
            "results_count": len(organic),
            "results": [
                {
                    "title": str(r.get("title") or ""),
                    "url": str(r.get("link") or ""),
                    "snippet": str(r.get("snippet") or "")[:300],
                }
                for r in organic[:num]
                if isinstance(r, dict)
            ],
            "artifacts": artifacts,
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)
