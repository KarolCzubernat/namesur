"""Klienci i defensywne parsery 6 darmowych, bezkluczowych publicznych API tożsamości.

1. Gravatar REST API v3 (SHA-256 dokładnie podanego e-maila — NIE usuwa kropek Gmaila!)
2. keys.openpgp.org VKS v1 (application/pgp-keys, ASCII-armored, zweryfikowany opt-in)
3. Ubuntu Keyserver (keyserver.ubuntu.com, HKP options=mr, archiwum niezweryfikowane)
4. GitLab Public API v4 (60 req/godz.)
5. GitHub REST API (Core 60 req/godz., Search 10 req/min; brak /search/code)
6. Keybase Public API 1.0 (brak wyszukiwania po e-mailu; pomija domeny publiczne)
"""

from __future__ import annotations

import hashlib
import re
import urllib.parse
from datetime import datetime, timezone
from typing import Any

from namesur.identity.cache import IdentityCache
from namesur.identity.http_client import IdentityHttpClient
from namesur.identity.models import IdentityOptions, IdentityProviderResult
from namesur.leaks.providers import is_public_email_domain

GRAVATAR_BASE = "https://api.gravatar.com/v3"
OPENPGP_VKS_BASE = "https://keys.openpgp.org/vks/v1"
UBUNTU_HKP_BASE = "https://keyserver.ubuntu.com/pks/lookup"
GITLAB_BASE = "https://gitlab.com/api/v4"
GITHUB_BASE = "https://api.github.com"
KEYBASE_LOOKUP_URL = "https://keybase.io/_/api/1.0/user/lookup.json"

_UID_EMAIL_RE = re.compile(r"<([^>]+@[^>]+)>")
_PGP_BEGIN = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
_PGP_END = "-----END PGP PUBLIC KEY BLOCK-----"
_GITHUB_NOREPLY_SUFFIX = "users.noreply.github.com"


def _ts_to_iso_year_date(raw_ts: str) -> str:
    if not raw_ts or not raw_ts.strip().isdigit():
        return ""
    try:
        dt = datetime.fromtimestamp(int(raw_ts.strip()), tz=timezone.utc)
        return dt.strftime("%Y-%m-%d")
    except (ValueError, OSError, OverflowError):
        return ""


def _check_budget(
    cache: IdentityCache,
    bucket: str,
    limit: int,
    window_seconds: float,
) -> tuple[bool, str]:
    info = cache.get_budget(bucket, limit, window_seconds)
    if info["remaining"] <= 0:
        unit = "min" if window_seconds <= 60 else "godz."
        return False, f"Wyczerpano lokalny budżet {bucket} ({info['used']}/{info['limit']} / {unit})."
    return True, ""


# ─────────────────────────────────────────────────────────────
#  1. Gravatar REST API v3
# ─────────────────────────────────────────────────────────────

def gravatar_sha256(email: str) -> str:
    """Wylicza SHA-256 (64 znaki hex, lowercase) bez usuwania kropek w Gmailu."""
    return hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()


def parse_gravatar_profile(payload: Any) -> dict[str, Any]:
    """Defensywnie parsuje profil Gravatar v3 (bez wymagania pól płatnych/z kluczem)."""
    if not isinstance(payload, dict):
        return {}

    verified_accounts: list[dict[str, Any]] = []
    raw_accounts = payload.get("verified_accounts")
    if isinstance(raw_accounts, list):
        for acc in raw_accounts:
            if not isinstance(acc, dict):
                continue
            verified_accounts.append(
                {
                    "service_type": str(acc.get("service_type") or "").strip(),
                    "service_label": str(acc.get("service_label") or "").strip(),
                    "url": str(acc.get("url") or "").strip(),
                    "is_hidden": bool(acc.get("is_hidden", False)),
                }
            )

    return {
        "hash": str(payload.get("hash") or "").strip(),
        "display_name": str(payload.get("display_name") or "").strip(),
        "profile_url": str(payload.get("profile_url") or "").strip(),
        "avatar_url": str(payload.get("avatar_url") or "").strip(),
        "location": str(payload.get("location") or "").strip(),
        "description": str(payload.get("description") or "").strip(),
        "job_title": str(payload.get("job_title") or "").strip(),
        "company": str(payload.get("company") or "").strip(),
        "verified_accounts": verified_accounts,
    }


class GravatarClient:
    """Klient Gravatar REST API v3 (100 req/godz., brak klucza)."""

    name = "gravatar"

    def __init__(
        self,
        http: IdentityHttpClient,
        cache: IdentityCache,
        options: IdentityOptions,
    ) -> None:
        self.http = http
        self.cache = cache
        self.options = options
        self.halted_reason: str | None = None

    def lookup_email(self, email: str) -> IdentityProviderResult:
        if self.halted_reason:
            return IdentityProviderResult(self.name, "rate_limited", message=self.halted_reason)

        digest = gravatar_sha256(email)
        cache_key = f"sha256:{digest}"
        if self.options.use_cache:
            cached = self.cache.get(self.name, cache_key, self.options.profile_ttl_seconds)
            if cached is not None:
                if cached.get("_not_found"):
                    return IdentityProviderResult(self.name, "not_found", from_cache=True)
                return IdentityProviderResult(self.name, "hit", data=cached, from_cache=True)

        ok, reason = _check_budget(self.cache, self.name, self.options.gravatar_hourly_limit, 3600.0)
        if not ok:
            return IdentityProviderResult(self.name, "skipped_quota", message=reason)

        url = f"{GRAVATAR_BASE}/profiles/{digest}"
        resp = self.http.get(
            self.name,
            url,
            accept="application/json",
            min_interval=self.options.gravatar_interval,
        )
        if resp.status_code is not None:
            self.cache.record_request(self.name)

        rem = resp.header_int("x-ratelimit-remaining", "ratelimit-remaining")
        if resp.rate_limited or rem == 0:
            self.halted_reason = "Gravatar osiągnął limit zapytań — wstrzymano dalsze sprawdzania."
            if resp.rate_limited:
                return IdentityProviderResult(self.name, "rate_limited", message=self.halted_reason)

        if resp.status_code == 404:
            self.cache.set(self.name, cache_key, {"_not_found": True})
            return IdentityProviderResult(self.name, "not_found")

        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return IdentityProviderResult(self.name, "error", message=resp.error or f"HTTP {resp.status_code}")

        parsed = parse_gravatar_profile(resp.data)
        self.cache.set(self.name, cache_key, parsed)
        return IdentityProviderResult(self.name, "hit", data=parsed)


# ─────────────────────────────────────────────────────────────
#  2. keys.openpgp.org (VKS v1)
# ─────────────────────────────────────────────────────────────

def parse_openpgp_vks_key(raw_text: str) -> dict[str, Any]:
    """Sprawdza poprawność bloku ASCII-armored PGP (bez przechowywania całego klucza)."""
    text = raw_text or ""
    has_begin = _PGP_BEGIN in text
    has_end = _PGP_END in text
    valid = has_begin and has_end
    if not valid:
        return {"verified_key_found": False, "key_length": 0, "key_sha256": ""}
    digest = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:16]
    return {
        "verified_key_found": True,
        "key_length": len(text),
        "key_sha256": digest,
    }


class OpenPGPVKSClient:
    """Klient keys.openpgp.org VKS v1 (zweryfikowany opt-in klucz OpenPGP)."""

    name = "openpgp"

    def __init__(
        self,
        http: IdentityHttpClient,
        cache: IdentityCache,
        options: IdentityOptions,
    ) -> None:
        self.http = http
        self.cache = cache
        self.options = options
        self.halted_reason: str | None = None

    def lookup_email(self, email: str) -> IdentityProviderResult:
        if self.halted_reason:
            return IdentityProviderResult(self.name, "rate_limited", message=self.halted_reason)

        normalized = email.strip().lower()
        cache_key = f"email:{normalized}"
        if self.options.use_cache:
            cached = self.cache.get(self.name, cache_key, self.options.profile_ttl_seconds)
            if cached is not None:
                if cached.get("_not_found"):
                    return IdentityProviderResult(self.name, "not_found", from_cache=True)
                return IdentityProviderResult(self.name, "hit", data=cached, from_cache=True)

        url = f"{OPENPGP_VKS_BASE}/by-email/{urllib.parse.quote(normalized, safe='')}"
        resp = self.http.get(
            self.name,
            url,
            accept="application/pgp-keys",
            min_interval=self.options.openpgp_interval,
            parse_json=False,
        )
        if resp.status_code is not None:
            self.cache.record_request(self.name)

        if resp.rate_limited:
            self.halted_reason = "keys.openpgp.org zwrócił HTTP 429 — wstrzymano dalsze zapytania."
            return IdentityProviderResult(self.name, "rate_limited", message=self.halted_reason)

        if resp.status_code == 404:
            self.cache.set(self.name, cache_key, {"_not_found": True})
            return IdentityProviderResult(self.name, "not_found")

        if resp.status_code != 200:
            return IdentityProviderResult(self.name, "error", message=resp.error or f"HTTP {resp.status_code}")

        parsed = parse_openpgp_vks_key(resp.text)
        if not parsed["verified_key_found"]:
            return IdentityProviderResult(
                self.name,
                "error",
                message="Odpowiedź 200 nie zawiera poprawnego bloku ASCII-armored PGP.",
            )

        self.cache.set(self.name, cache_key, parsed)
        return IdentityProviderResult(self.name, "hit", data=parsed)


# ─────────────────────────────────────────────────────────────
#  3. Ubuntu Keyserver (HKP options=mr)
# ─────────────────────────────────────────────────────────────

def parse_ubuntu_hkp_mr(raw_text: str) -> dict[str, Any]:
    """Parsuje odpowiedź `op=index&options=mr` (`info:/pub:/uid:`).

    Defensywnie odrzuca HTML / nieoczekiwane komunikaty.
    """
    if not raw_text or not raw_text.strip():
        return {"valid_format": False, "keys": []}

    stripped = raw_text.lstrip()
    if stripped.startswith("<") and ("<html" in stripped.lower() or "<!doctype" in stripped.lower()):
        return {"valid_format": False, "keys": [], "error": "Otrzymano HTML zamiast formatu HKP mr."}

    keys: list[dict[str, Any]] = []
    current_key: dict[str, Any] | None = None
    saw_hkp_marker = False

    for line in raw_text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(":")
        tag = parts[0].lower()

        if tag == "info":
            saw_hkp_marker = True
        elif tag == "pub" and len(parts) >= 5:
            saw_hkp_marker = True
            flags = parts[6] if len(parts) >= 7 else ""
            current_key = {
                "key_id": parts[1].strip().upper(),
                "algo": parts[2].strip(),
                "key_len": parts[3].strip(),
                "created": _ts_to_iso_year_date(parts[4]),
                "expires": _ts_to_iso_year_date(parts[5]) if len(parts) >= 6 else "",
                "flags": flags.strip(),
                "revoked": "r" in flags,
                "disabled": "d" in flags,
                "expired": "e" in flags,
                "uids": [],
            }
            keys.append(current_key)
        elif tag == "uid" and len(parts) >= 2 and current_key is not None:
            saw_hkp_marker = True
            uid_text = urllib.parse.unquote(parts[1]).strip()
            email_match = _UID_EMAIL_RE.search(uid_text)
            uid_email = email_match.group(1).strip().lower() if email_match else ""
            uid_name = _UID_EMAIL_RE.sub("", uid_text).strip()
            uid_flags = parts[4] if len(parts) >= 5 else ""
            current_key["uids"].append(
                {
                    "raw": uid_text,
                    "name": uid_name,
                    "email": uid_email,
                    "created": _ts_to_iso_year_date(parts[2]) if len(parts) >= 3 else "",
                    "flags": uid_flags.strip(),
                }
            )

    return {"valid_format": saw_hkp_marker, "keys": keys}


class UbuntuHKPClient:
    """Klient historycznego archiwum `keyserver.ubuntu.com` (HKP, niezweryfikowane)."""

    name = "ubuntu_hkp"

    def __init__(
        self,
        http: IdentityHttpClient,
        cache: IdentityCache,
        options: IdentityOptions,
    ) -> None:
        self.http = http
        self.cache = cache
        self.options = options
        self.halted_reason: str | None = None

    def lookup_email(self, email: str) -> IdentityProviderResult:
        if self.halted_reason:
            return IdentityProviderResult(self.name, "rate_limited", message=self.halted_reason)

        normalized = email.strip().lower()
        cache_key = f"email:{normalized}"
        if self.options.use_cache:
            cached = self.cache.get(self.name, cache_key, self.options.profile_ttl_seconds)
            if cached is not None:
                if cached.get("_not_found"):
                    return IdentityProviderResult(self.name, "not_found", from_cache=True)
                return IdentityProviderResult(self.name, "hit", data=cached, from_cache=True)

        query = urllib.parse.quote(normalized, safe="")
        url = f"{UBUNTU_HKP_BASE}?op=index&options=mr&search={query}"
        resp = self.http.get(
            self.name,
            url,
            accept="text/plain",
            min_interval=self.options.ubuntu_hkp_interval,
            parse_json=False,
        )
        if resp.status_code is not None:
            self.cache.record_request(self.name)

        if resp.rate_limited:
            self.halted_reason = "Ubuntu HKP zwrócił HTTP 429 — wstrzymano dalsze zapytania."
            return IdentityProviderResult(self.name, "rate_limited", message=self.halted_reason)

        if resp.status_code == 404:
            self.cache.set(self.name, cache_key, {"_not_found": True})
            return IdentityProviderResult(self.name, "not_found")

        if resp.status_code != 200:
            return IdentityProviderResult(self.name, "error", message=resp.error or f"HTTP {resp.status_code}")

        parsed = parse_ubuntu_hkp_mr(resp.text)
        if not parsed.get("valid_format"):
            return IdentityProviderResult(
                self.name,
                "error",
                message=parsed.get("error") or "Nieprawidłowa odpowiedź HKP mr.",
            )
        if not parsed["keys"]:
            self.cache.set(self.name, cache_key, {"_not_found": True})
            return IdentityProviderResult(self.name, "not_found")

        self.cache.set(self.name, cache_key, parsed)
        return IdentityProviderResult(self.name, "hit", data=parsed)


# ─────────────────────────────────────────────────────────────
#  4. GitLab Public API (v4)
# ─────────────────────────────────────────────────────────────

def parse_gitlab_users(payload: Any) -> list[dict[str, Any]]:
    """Defensywnie parsuje tablicę użytkowników z GitLab API v4."""
    if not isinstance(payload, list):
        return []
    users: list[dict[str, Any]] = []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        username = str(entry.get("username") or "").strip()
        if not username:
            continue
        public_email = entry.get("public_email")
        users.append(
            {
                "id": entry.get("id"),
                "username": username,
                "name": str(entry.get("name") or "").strip(),
                "state": str(entry.get("state") or "").strip(),
                "web_url": str(entry.get("web_url") or "").strip(),
                "avatar_url": str(entry.get("avatar_url") or "").strip(),
                "public_email": str(public_email).strip().lower() if public_email else "",
            }
        )
    return users


class GitLabClient:
    """Klient GitLab Public API v4 (60 req/godz. per IP)."""

    name = "gitlab"

    def __init__(
        self,
        http: IdentityHttpClient,
        cache: IdentityCache,
        options: IdentityOptions,
    ) -> None:
        self.http = http
        self.cache = cache
        self.options = options
        self.halted_reason: str | None = None

    def _query(self, cache_key: str, url: str) -> IdentityProviderResult:
        if self.halted_reason:
            return IdentityProviderResult(self.name, "rate_limited", message=self.halted_reason)

        if self.options.use_cache:
            cached = self.cache.get(self.name, cache_key, self.options.profile_ttl_seconds)
            if cached is not None:
                users = cached.get("users") or []
                return IdentityProviderResult(
                    self.name,
                    "hit" if users else "not_found",
                    data=cached,
                    from_cache=True,
                )

        ok, reason = _check_budget(self.cache, self.name, self.options.gitlab_hourly_limit, 3600.0)
        if not ok:
            return IdentityProviderResult(self.name, "skipped_quota", message=reason)

        resp = self.http.get(
            self.name,
            url,
            accept="application/json",
            min_interval=self.options.gitlab_interval,
        )
        if resp.status_code is not None:
            self.cache.record_request(self.name)

        rem = resp.header_int("ratelimit-remaining", "x-ratelimit-remaining")
        if resp.rate_limited or resp.status_code in (403, 429) or rem == 0:
            self.halted_reason = "GitLab osiągnął limit lub zablokował dostęp — wstrzymano dalsze zapytania."
            if resp.rate_limited or resp.status_code in (403, 429):
                return IdentityProviderResult(self.name, "rate_limited", message=self.halted_reason)

        if resp.status_code != 200 or not isinstance(resp.data, list):
            return IdentityProviderResult(self.name, "error", message=resp.error or f"HTTP {resp.status_code}")

        users = parse_gitlab_users(resp.data)
        data = {"users": users}
        self.cache.set(self.name, cache_key, data)
        return IdentityProviderResult(self.name, "hit" if users else "not_found", data=data)

    def search(self, query: str) -> IdentityProviderResult:
        cleaned = query.strip()
        q_enc = urllib.parse.quote(cleaned, safe="")
        return self._query(f"search:{cleaned.lower()}", f"{GITLAB_BASE}/users?search={q_enc}&per_page=10")

    def lookup_username(self, username: str) -> IdentityProviderResult:
        cleaned = username.strip()
        u_enc = urllib.parse.quote(cleaned, safe="")
        return self._query(f"username:{cleaned.lower()}", f"{GITLAB_BASE}/users?username={u_enc}")


# ─────────────────────────────────────────────────────────────
#  5. GitHub REST API (Core 60/h, Search 10/min; brak /search/code)
# ─────────────────────────────────────────────────────────────

def parse_github_user(payload: Any) -> dict[str, Any]:
    """Parsuje pojedynczy obiekt z `GET /users/{username}`."""
    if not isinstance(payload, dict) or not payload.get("login"):
        return {}
    email_raw = payload.get("email")
    return {
        "login": str(payload.get("login") or "").strip(),
        "name": str(payload.get("name") or "").strip(),
        "bio": str(payload.get("bio") or "").strip(),
        "company": str(payload.get("company") or "").strip(),
        "location": str(payload.get("location") or "").strip(),
        "blog": str(payload.get("blog") or "").strip(),
        "twitter_username": str(payload.get("twitter_username") or "").strip(),
        "email": str(email_raw).strip().lower() if email_raw else "",
        "html_url": str(payload.get("html_url") or "").strip(),
        "avatar_url": str(payload.get("avatar_url") or "").strip(),
        "created_at": str(payload.get("created_at") or "").strip(),
        "public_repos": payload.get("public_repos"),
    }


def parse_github_search(payload: Any) -> list[dict[str, Any]]:
    """Parsuje `GET /search/users?q=...` (zwraca uproszczone obiekty z `items`)."""
    if not isinstance(payload, dict):
        return []
    raw_items = payload.get("items")
    if not isinstance(raw_items, list):
        return []
    items: list[dict[str, Any]] = []
    for entry in raw_items:
        if not isinstance(entry, dict) or not entry.get("login"):
            continue
        items.append(
            {
                "login": str(entry.get("login") or "").strip(),
                "html_url": str(entry.get("html_url") or "").strip(),
                "avatar_url": str(entry.get("avatar_url") or "").strip(),
                "score": entry.get("score"),
            }
        )
    return items


def parse_github_events_emails(payload: Any) -> list[dict[str, str]]:
    """Wydobywa publiczne e-maile autorów z `PushEvent`, pomijając `users.noreply.github.com`."""
    if not isinstance(payload, list):
        return []
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    for event in payload:
        if not isinstance(event, dict) or event.get("type") != "PushEvent":
            continue
        ev_payload = event.get("payload") or {}
        if not isinstance(ev_payload, dict):
            continue
        commits = ev_payload.get("commits") or []
        if not isinstance(commits, list):
            continue
        for commit in commits:
            if not isinstance(commit, dict):
                continue
            author = commit.get("author") or {}
            if not isinstance(author, dict):
                continue
            email = str(author.get("email") or "").strip().lower()
            name = str(author.get("name") or "").strip()
            if not email or "@" not in email:
                continue
            if _GITHUB_NOREPLY_SUFFIX in email:
                continue
            if email not in seen:
                seen.add(email)
                found.append({"email": email, "name": name})
    return found


class GitHubClient:
    """Klient GitHub REST API (Core 60/godz., Search 10/min; zawsze wysyła User-Agent)."""

    name = "github"
    core_bucket = "github_core"
    search_bucket = "github_search"

    def __init__(
        self,
        http: IdentityHttpClient,
        cache: IdentityCache,
        options: IdentityOptions,
    ) -> None:
        self.http = http
        self.cache = cache
        self.options = options
        self.core_halted_reason: str | None = None
        self.search_halted_reason: str | None = None

    def get_user(self, username: str) -> IdentityProviderResult:
        if self.core_halted_reason:
            return IdentityProviderResult(self.name, "rate_limited", message=self.core_halted_reason)

        cleaned = username.strip()
        cache_key = f"user:{cleaned.lower()}"
        if self.options.use_cache:
            cached = self.cache.get(self.name, cache_key, self.options.profile_ttl_seconds)
            if cached is not None:
                if cached.get("_not_found"):
                    return IdentityProviderResult(self.name, "not_found", from_cache=True)
                return IdentityProviderResult(self.name, "hit", data=cached, from_cache=True)

        ok, reason = _check_budget(
            self.cache, self.core_bucket, self.options.github_core_hourly_limit, 3600.0
        )
        if not ok:
            return IdentityProviderResult(self.name, "skipped_quota", message=reason)

        url = f"{GITHUB_BASE}/users/{urllib.parse.quote(cleaned, safe='')}"
        resp = self.http.get(
            self.core_bucket,
            url,
            accept="application/vnd.github+json",
            min_interval=self.options.github_interval,
        )
        if resp.status_code is not None:
            self.cache.record_request(self.core_bucket)

        rem = resp.header_int("x-ratelimit-remaining")
        if resp.rate_limited or rem == 0:
            self.core_halted_reason = "GitHub Core osiągnął limit 60 req/godz. — wstrzymano dalsze zapytania."
            if resp.rate_limited:
                return IdentityProviderResult(self.name, "rate_limited", message=self.core_halted_reason)

        if resp.status_code == 404:
            self.cache.set(self.name, cache_key, {"_not_found": True})
            return IdentityProviderResult(self.name, "not_found")

        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return IdentityProviderResult(self.name, "error", message=resp.error or f"HTTP {resp.status_code}")

        parsed = parse_github_user(resp.data)
        if not parsed:
            return IdentityProviderResult(self.name, "not_found")
        self.cache.set(self.name, cache_key, parsed)
        return IdentityProviderResult(self.name, "hit", data=parsed)

    def search_users(self, query: str, per_page: int = 5) -> IdentityProviderResult:
        if self.search_halted_reason:
            return IdentityProviderResult(self.name, "rate_limited", message=self.search_halted_reason)

        cleaned = query.strip()
        cache_key = f"search:{cleaned.lower()}:{per_page}"
        if self.options.use_cache:
            cached = self.cache.get(self.name, cache_key, self.options.profile_ttl_seconds)
            if cached is not None:
                items = cached.get("items") or []
                return IdentityProviderResult(
                    self.name,
                    "hit" if items else "not_found",
                    data=cached,
                    from_cache=True,
                )

        ok, reason = _check_budget(
            self.cache, self.search_bucket, self.options.github_search_minute_limit, 60.0
        )
        if not ok:
            return IdentityProviderResult(self.name, "skipped_quota", message=reason)

        url = f"{GITHUB_BASE}/search/users?q={urllib.parse.quote(cleaned, safe='')}&per_page={per_page}"
        resp = self.http.get(
            self.search_bucket,
            url,
            accept="application/vnd.github+json",
            min_interval=self.options.github_search_interval,
        )
        if resp.status_code is not None:
            self.cache.record_request(self.search_bucket)

        rem = resp.header_int("x-ratelimit-remaining")
        if resp.rate_limited or rem == 0:
            self.search_halted_reason = "GitHub Search osiągnął limit 10 req/min — wstrzymano wyszukiwania."
            if resp.rate_limited:
                return IdentityProviderResult(self.name, "rate_limited", message=self.search_halted_reason)

        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return IdentityProviderResult(self.name, "error", message=resp.error or f"HTTP {resp.status_code}")

        items = parse_github_search(resp.data)
        data = {"items": items, "total_count": resp.data.get("total_count", len(items))}
        self.cache.set(self.name, cache_key, data)
        return IdentityProviderResult(self.name, "hit" if items else "not_found", data=data)

    def get_public_events_emails(self, username: str) -> IdentityProviderResult:
        if self.core_halted_reason:
            return IdentityProviderResult(self.name, "rate_limited", message=self.core_halted_reason)

        cleaned = username.strip()
        cache_key = f"events_emails:{cleaned.lower()}"
        if self.options.use_cache:
            cached = self.cache.get(self.name, cache_key, self.options.profile_ttl_seconds)
            if cached is not None:
                emails = cached.get("emails") or []
                return IdentityProviderResult(
                    self.name,
                    "hit" if emails else "not_found",
                    data=cached,
                    from_cache=True,
                )

        ok, reason = _check_budget(
            self.cache, self.core_bucket, self.options.github_core_hourly_limit, 3600.0
        )
        if not ok:
            return IdentityProviderResult(self.name, "skipped_quota", message=reason)

        url = f"{GITHUB_BASE}/users/{urllib.parse.quote(cleaned, safe='')}/events/public?per_page=30"
        resp = self.http.get(
            self.core_bucket,
            url,
            accept="application/vnd.github+json",
            min_interval=self.options.github_interval,
        )
        if resp.status_code is not None:
            self.cache.record_request(self.core_bucket)

        rem = resp.header_int("x-ratelimit-remaining")
        if resp.rate_limited or rem == 0:
            self.core_halted_reason = "GitHub Core osiągnął limit 60 req/godz. — wstrzymano dalsze zapytania."
            if resp.rate_limited:
                return IdentityProviderResult(self.name, "rate_limited", message=self.core_halted_reason)

        if resp.status_code == 404:
            self.cache.set(self.name, cache_key, {"emails": []})
            return IdentityProviderResult(self.name, "not_found", data={"emails": []})

        if resp.status_code != 200 or not isinstance(resp.data, list):
            return IdentityProviderResult(self.name, "error", message=resp.error or f"HTTP {resp.status_code}")

        emails = parse_github_events_emails(resp.data)
        data = {"emails": emails}
        self.cache.set(self.name, cache_key, data)
        return IdentityProviderResult(self.name, "hit" if emails else "not_found", data=data)


# ─────────────────────────────────────────────────────────────
#  6. Keybase Public API (1.0) — bez wyszukiwania po e-mailu
# ─────────────────────────────────────────────────────────────

def parse_keybase_lookup(payload: Any) -> tuple[str, list[dict[str, Any]], str]:
    """Parsuje odpowiedź Keybase `lookup.json`.

    Sprawdza `status.code == 0` oraz obsługuje `them` jako listę ALBO pojedynczy
    słownik (pomijając elementy `null`).
    """
    if not isinstance(payload, dict):
        return "error", [], "Nieprawidłowa odpowiedź Keybase (oczekiwano JSON)."

    status_block = payload.get("status")
    if not isinstance(status_block, dict):
        return "error", [], "Brak sekcji 'status' w odpowiedzi Keybase."

    code = status_block.get("code")
    if code != 0:
        desc = str(status_block.get("desc") or status_block.get("name") or f"code={code}")
        return "error", [], f"Keybase błąd statusu: {desc}"

    raw_them = payload.get("them")
    if raw_them is None:
        return "not_found", [], ""

    raw_entries: list[Any]
    if isinstance(raw_them, dict):
        raw_entries = [raw_them]
    elif isinstance(raw_them, list):
        raw_entries = raw_them
    else:
        return "not_found", [], ""

    users: list[dict[str, Any]] = []
    for entry in raw_entries:
        if not isinstance(entry, dict):
            continue
        basics = entry.get("basics") if isinstance(entry.get("basics"), dict) else {}
        profile = entry.get("profile") if isinstance(entry.get("profile"), dict) else {}
        proofs_block = (
            entry.get("proofs_summary") if isinstance(entry.get("proofs_summary"), dict) else {}
        )
        raw_proofs = proofs_block.get("all") if isinstance(proofs_block.get("all"), list) else []
        proofs: list[dict[str, Any]] = []
        for p in raw_proofs:
            if not isinstance(p, dict):
                continue
            proofs.append(
                {
                    "proof_type": str(p.get("proof_type") or "").strip(),
                    "nametag": str(p.get("nametag") or "").strip(),
                    "service_url": str(p.get("service_url") or "").strip(),
                    "proof_url": str(p.get("proof_url") or "").strip(),
                    "state": p.get("state"),
                }
            )

        # Odciski kluczy PGP (do bezkosztowej korelacji z VKS / HKP)
        pub_keys = entry.get("public_keys") if isinstance(entry.get("public_keys"), dict) else {}
        primary = pub_keys.get("primary") if isinstance(pub_keys.get("primary"), dict) else {}
        fingerprint = str(primary.get("key_fingerprint") or "").strip().upper()

        ctime = basics.get("ctime")
        created_date = _ts_to_iso_year_date(str(ctime)) if ctime is not None else ""
        username = str(basics.get("username") or "").strip()
        if not username:
            continue

        users.append(
            {
                "username": username,
                "created": created_date,
                "full_name": str(profile.get("full_name") or "").strip(),
                "location": str(profile.get("location") or "").strip(),
                "bio": str(profile.get("bio") or "").strip(),
                "proofs": proofs,
                "pgp_fingerprint": fingerprint,
            }
        )

    return ("hit" if users else "not_found"), users, ""


class KeybaseClient:
    """Klient Keybase Public API 1.0 (nicki, github/twitter, własne domeny)."""

    name = "keybase"

    def __init__(
        self,
        http: IdentityHttpClient,
        cache: IdentityCache,
        options: IdentityOptions,
    ) -> None:
        self.http = http
        self.cache = cache
        self.options = options
        self.halted_reason: str | None = None

    def _lookup(self, cache_key: str, query_params: dict[str, str]) -> IdentityProviderResult:
        if self.halted_reason:
            return IdentityProviderResult(self.name, "rate_limited", message=self.halted_reason)

        if self.options.use_cache:
            cached = self.cache.get(self.name, cache_key, self.options.profile_ttl_seconds)
            if cached is not None:
                users = cached.get("users") or []
                return IdentityProviderResult(
                    self.name,
                    "hit" if users else "not_found",
                    data=cached,
                    from_cache=True,
                )

        qs = urllib.parse.urlencode(query_params)
        url = f"{KEYBASE_LOOKUP_URL}?{qs}"
        resp = self.http.get(
            self.name,
            url,
            accept="application/json",
            min_interval=self.options.keybase_interval,
        )
        if resp.status_code is not None:
            self.cache.record_request(self.name)

        if resp.rate_limited:
            self.halted_reason = "Keybase zwrócił HTTP 429 — wstrzymano dalsze zapytania."
            return IdentityProviderResult(self.name, "rate_limited", message=self.halted_reason)

        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return IdentityProviderResult(self.name, "error", message=resp.error or f"HTTP {resp.status_code}")

        status, users, msg = parse_keybase_lookup(resp.data)
        if status == "error":
            return IdentityProviderResult(self.name, "error", message=msg)

        data = {"users": users}
        self.cache.set(self.name, cache_key, data)
        return IdentityProviderResult(self.name, status, data=data)

    def lookup_usernames(self, usernames: list[str]) -> IdentityProviderResult:
        cleaned = [u.strip().lower() for u in usernames if u.strip()]
        if not cleaned:
            return IdentityProviderResult(self.name, "not_found", data={"users": []})
        joined = ",".join(dict.fromkeys(cleaned))
        return self._lookup(f"usernames:{joined}", {"usernames": joined})

    def lookup_github(self, login: str) -> IdentityProviderResult:
        cleaned = login.strip().lower()
        return self._lookup(f"github:{cleaned}", {"github": cleaned})

    def lookup_twitter(self, login: str) -> IdentityProviderResult:
        cleaned = login.strip().lower()
        return self._lookup(f"twitter:{cleaned}", {"twitter": cleaned})

    def lookup_domain(self, domain: str) -> IdentityProviderResult:
        normalized = domain.strip().lower()
        if is_public_email_domain(normalized):
            return IdentityProviderResult(
                self.name,
                "disabled",
                message=f"Pominięto domenę publiczną '{normalized}' w Keybase domain=.",
            )
        return self._lookup(f"domain:{normalized}", {"domain": normalized})
