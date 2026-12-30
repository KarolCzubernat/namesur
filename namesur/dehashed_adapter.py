"""Adapter DeHashed API v2 (`--dehashed`) — wyłącznie zapytania po adresie e-mail.

Specyfikacja zweryfikowana w dokumentacji DeHashed API v2:
- Endpoint: `POST https://api.dehashed.com/v2/search`
- Nagłówek autoryzacji: `Dehashed-Api-Key: <DEHASHED_API_KEY>`
- Body JSON: `{"query": 'email:"user@example.com"', "page": 1, "size": 10000, "de_dupe": true, "wildcard": false, "regex": false}`
- Plan: **płatny** (wymaga aktywnej subskrypcji i kredytów API — dlatego flaga `--dehashed`
  jest ściśle opcjonalna i NIE należy do `--need-api-free` ani `--full-run`).

Bezpieczeństwo danych:
- Narzędzie **nigdy nie przechowuje ani nie zwraca** jawnych haseł ani hashy haseł.
- Pola `password` i `hashed_password` są natychmiast usuwane i zastępowane flagami
  logicznymi `has_password` / `has_hashed_password`.
- Wszystkie pozostałe metadane rekordu (np. `database_name`, `obtained_from`, `email`,
  `username`, `name`, `phone`, `address`, `ip_address`, `vin`, `url`, `domain`,
  `social`, `country`, `license_plate`) są zachowywane w całości.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from namesur.free_apis.cache import FreeApiCache
from namesur.free_apis.http_client import FreeApiHttpClient
from namesur.free_apis.keys import DEFAULT_USER_KEYS_FILE, _project_env_path, mask_secret, parse_env_file
from namesur.proxy import build_urllib_opener

DEHASHED_API_URL = "https://api.dehashed.com/v2/search"
DEHASHED_ENV_VAR = "DEHASHED_API_KEY"
DEHASHED_SIGNUP_URL = "https://www.dehashed.com/"
DEHASHED_CACHE_TTL_SECONDS = 7 * 86_400
DEHASHED_MAX_PAGE_SIZE = 10_000

_CREDENTIAL_FIELDS = frozenset(
    {
        "password",
        "hashed_password",
        "passwd",
        "pwd",
        "pass_hash",
        "password_hash",
        "salt",
        "cookie",
        "cookies",
        "session_token",
        "auth_token",
        "access_token",
        "refresh_token",
    }
)


def load_dehashed_key(
    keys_file: Path | str | None = None,
    *,
    env: dict[str, str] | None = None,
    project_env: Path | None = None,
    user_env: Path | None = None,
) -> tuple[str | None, str]:
    """Wczytuje `DEHASHED_API_KEY` (priorytet: `--keys-file` > `env` > `.env` > `~/.config/...`)."""
    active_env = os.environ if env is None else env
    sources: list[tuple[str, dict[str, str]]] = []
    if keys_file:
        kf = Path(keys_file).expanduser()
        sources.append((f"keys-file:{kf}", parse_env_file(kf)))
    sources.append(("env", {DEHASHED_ENV_VAR: active_env.get(DEHASHED_ENV_VAR, "")}))
    sources.append((".env", parse_env_file(project_env if project_env is not None else _project_env_path())))
    sources.append(("user-config", parse_env_file(user_env if user_env is not None else DEFAULT_USER_KEYS_FILE)))

    for label, mapping in sources:
        val = (mapping.get(DEHASHED_ENV_VAR) or "").strip()
        if val:
            return val, label
    return None, "-"


def sanitize_dehashed_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Zachowuje wszystkie metadane rekordu DeHashed, usuwając hasła/hashe/cookies."""
    cleaned: dict[str, Any] = {}
    has_password = bool(str(entry.get("password") or "").strip())
    has_hashed = bool(str(entry.get("hashed_password") or "").strip())

    for key, val in entry.items():
        kl = str(key).lower()
        if kl in _CREDENTIAL_FIELDS:
            continue
        if val is None or val == "" or val == []:
            continue
        cleaned[str(key)] = val

    cleaned["has_password"] = has_password
    cleaned["has_hashed_password"] = has_hashed
    return cleaned


@dataclass
class DeHashedEmailResult:
    """Wynik zapytania DeHashed v2 dla pojedynczego adresu e-mail."""

    email: str
    status: str  # hit | not_found | error | rate_limited | auth_error | missing_key
    total: int = 0
    balance: int | None = None
    took: float | None = None
    entries: list[dict[str, Any]] = field(default_factory=list)
    databases: list[str] = field(default_factory=list)
    pages_fetched: int = 0
    from_cache: bool = False
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "email": self.email,
            "status": self.status,
            "total": self.total,
            "balance": self.balance,
            "took": self.took,
            "entries_count": len(self.entries),
            "databases": list(self.databases),
            "entries": list(self.entries),
            "pages_fetched": self.pages_fetched,
            "from_cache": self.from_cache,
            "error": self.error,
        }


@dataclass
class DeHashedReport:
    """Zbiorczy raport z etapu `--dehashed` (wyłącznie zapytania po adresie e-mail)."""

    status: str  # ok | missing_key | auth_error | rate_limited | error
    key_source: str = "-"
    key_masked: str = ""
    emails_queried: int = 0
    emails_hit: int = 0
    total_entries: int = 0
    balance: int | None = None
    by_email: dict[str, DeHashedEmailResult] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": "dehashed_v2",
            "query_scope": "email_only",
            "status": self.status,
            "key_source": self.key_source,
            "key_masked": self.key_masked,
            "emails_queried": self.emails_queried,
            "emails_hit": self.emails_hit,
            "total_entries": self.total_entries,
            "balance": self.balance,
            "metadata_only_notice": (
                "Pola password i hashed_password są usuwane w parserze i zastępowane flagami has_password / has_hashed_password."
            ),
            "results": {em: res.to_dict() for em, res in self.by_email.items()},
            "warnings": list(self.warnings),
        }


class DeHashedClient:
    """Klient DeHashed API v2 (`POST /v2/search`, nagłówek `Dehashed-Api-Key`)."""

    def __init__(
        self,
        api_key: str,
        *,
        http: FreeApiHttpClient | None = None,
        cache: FreeApiCache | None = None,
        use_cache: bool = True,
        timeout: float = 20.0,
        proxy_url: str | None = None,
        min_interval: float = 0.6,
    ) -> None:
        self._api_key = api_key.strip()
        self._redact = lambda text: text.replace(self._api_key, "[REDACTED]") if (self._api_key and len(self._api_key) >= 6) else text
        self.http = http or FreeApiHttpClient(
            timeout=timeout,
            opener=build_urllib_opener(proxy_url),
            secret_redactor=self._redact,
        )
        self.cache = cache
        self.use_cache = use_cache
        self.min_interval = min_interval

    def search_email(
        self,
        email: str,
        *,
        size: int = DEHASHED_MAX_PAGE_SIZE,
        de_dupe: bool = True,
        fetch_all_pages: bool = True,
        max_pages: int = 10,
    ) -> DeHashedEmailResult:
        """Wysyła zapytanie `email:"<adres>"` (bez username'ów, telefonów i wildcardów)."""
        norm = email.strip().lower()
        cache_key = f"email_v2:{norm}:dd={int(de_dupe)}"

        if self.cache and self.use_cache:
            cached = self.cache.get("dehashed_v2", cache_key, DEHASHED_CACHE_TTL_SECONDS)
            if isinstance(cached, dict):
                return DeHashedEmailResult(
                    email=norm,
                    status=str(cached.get("status") or "not_found"),
                    total=int(cached.get("total") or 0),
                    balance=cached.get("balance"),
                    took=cached.get("took"),
                    entries=list(cached.get("entries") or []),
                    databases=list(cached.get("databases") or []),
                    pages_fetched=int(cached.get("pages_fetched") or 0),
                    from_cache=True,
                )

        headers = {"Dehashed-Api-Key": self._api_key}
        page_size = max(1, min(DEHASHED_MAX_PAGE_SIZE, int(size)))
        query_str = f'email:"{norm}"'

        all_entries: list[dict[str, Any]] = []
        databases: dict[str, None] = {}
        total = 0
        balance: int | None = None
        took: float | None = None
        pages_fetched = 0

        for page in range(1, max(1, max_pages) + 1):
            payload = {
                "query": query_str,
                "page": page,
                "size": page_size,
                "de_dupe": bool(de_dupe),
                "wildcard": False,
                "regex": False,
            }
            resp = self.http.post_json(
                "dehashed_v2",
                DEHASHED_API_URL,
                payload,
                headers=headers,
                min_interval=self.min_interval,
            )
            if resp.auth_error:
                return DeHashedEmailResult(
                    email=norm,
                    status="auth_error",
                    error=self._redact(resp.error or f"HTTP {resp.status_code}: błąd autoryzacji DeHashed."),
                    pages_fetched=pages_fetched,
                )
            if resp.rate_limited:
                return DeHashedEmailResult(
                    email=norm,
                    status="rate_limited",
                    error=self._redact(resp.error or "HTTP 429: przekroczono limit zapytań DeHashed."),
                    pages_fetched=pages_fetched,
                )
            if resp.status_code != 200 or not isinstance(resp.data, dict):
                return DeHashedEmailResult(
                    email=norm,
                    status="error",
                    error=self._redact(resp.error or f"HTTP {resp.status_code}"),
                    pages_fetched=pages_fetched,
                )

            pages_fetched += 1
            data = resp.data
            if data.get("balance") is not None:
                try:
                    balance = int(data["balance"])
                except (TypeError, ValueError):
                    pass
            if data.get("took") is not None:
                try:
                    took = float(data["took"])
                except (TypeError, ValueError):
                    pass
            total = int(data.get("total") or 0)
            raw_entries = data.get("entries") or []
            if not isinstance(raw_entries, list) or not raw_entries:
                break

            for raw_entry in raw_entries:
                if not isinstance(raw_entry, dict):
                    continue
                sanitized = sanitize_dehashed_entry(raw_entry)
                all_entries.append(sanitized)
                db_name = str(sanitized.get("database_name") or sanitized.get("obtained_from") or "").strip()
                if db_name:
                    databases.setdefault(db_name, None)

            if not fetch_all_pages or len(all_entries) >= total or len(raw_entries) < page_size:
                break

        status = "hit" if all_entries else "not_found"
        result = DeHashedEmailResult(
            email=norm,
            status=status,
            total=max(total, len(all_entries)),
            balance=balance,
            took=took,
            entries=all_entries,
            databases=list(databases.keys()),
            pages_fetched=pages_fetched,
            from_cache=False,
        )
        if self.cache:
            self.cache.set("dehashed_v2", cache_key, result.to_dict())
        return result


def run_dehashed_emails(
    emails: list[str],
    *,
    keys_file: Path | str | None = None,
    use_cache: bool = True,
    timeout: float = 20.0,
    proxy_url: str | None = None,
    http_override: FreeApiHttpClient | None = None,
    cache_override: FreeApiCache | None = None,
    key_override: str | None = None,
) -> DeHashedReport:
    """Sprawdza zdeduplikowaną listę adresów e-mail w DeHashed API v2 (bez username'ów)."""
    if key_override is not None:
        api_key, key_source = (key_override.strip() or None), "override"
    else:
        api_key, key_source = load_dehashed_key(keys_file=keys_file)

    if not api_key:
        return DeHashedReport(
            status="missing_key",
            key_source="-",
            warnings=[
                f"Brak klucza {DEHASHED_ENV_VAR}. Ustaw go w .env lub ~/.config/namesur_osint/api_keys.env "
                f"(plan płatny: {DEHASHED_SIGNUP_URL})."
            ],
        )

    unique_emails = list(dict.fromkeys(e.strip().lower() for e in emails if e and "@" in e))
    report = DeHashedReport(
        status="ok",
        key_source=key_source,
        key_masked=mask_secret(api_key),
    )

    owns_cache = cache_override is None
    cache = cache_override if cache_override is not None else FreeApiCache()
    client = DeHashedClient(
        api_key,
        http=http_override,
        cache=cache,
        use_cache=use_cache,
        timeout=timeout,
        proxy_url=proxy_url,
    )

    try:
        for em in unique_emails:
            res = client.search_email(em)
            report.by_email[em] = res
            report.emails_queried += 1
            if res.balance is not None:
                report.balance = res.balance
            if res.status == "hit":
                report.emails_hit += 1
                report.total_entries += len(res.entries)
            elif res.status in {"auth_error", "rate_limited"}:
                report.status = res.status
                if res.error:
                    report.warnings.append(res.error)
                break
            elif res.status == "error" and res.error:
                report.warnings.append(f"{em}: {res.error}")
    finally:
        if owns_cache:
            cache.close()

    return report


def format_dehashed_summary(report: DeHashedReport) -> str:
    """Formatuje zwięzłe podsumowanie wyników DeHashed (EN domyślnie, `--pl` PL)."""
    from namesur.i18n import tr

    lines = [
        f"=== {tr('DeHashed API v2 Summary (--dehashed, email-only)', 'Podsumowanie DeHashed API v2 (--dehashed, tylko e-mail)')}: status={report.status} ===",
        (
            f"{tr('Queried', 'Sprawdzono')}: {report.emails_queried} | {tr('Hits', 'Trafienia')}: {report.emails_hit} | "
            f"{tr('Records', 'Rekordy')}: {report.total_entries} | {tr('Credit balance', 'Saldo kredytów')}: {report.balance if report.balance is not None else 'n/a'}"
        ),
        tr(
            "Security notice: password and hashed_password values are stripped in parser (replaced with has_password / has_hashed_password flags).",
            "Uwaga bezpieczeństwa: wartości password i hashed_password są usuwane w parserze (zostają flagi has_password / has_hashed_password).",
        ),
    ]
    for em, res in list(report.by_email.items())[:10]:
        if res.status == "hit":
            dbs = ", ".join(res.databases[:8]) or tr("unknown database", "brak nazwy bazy")
            lines.append(f"  - {em}: {len(res.entries)} {tr('records', 'rekordów')} ({tr('databases', 'bazy')}: {dbs})")
    for w in report.warnings[:6]:
        lines.append(f"{tr('Note', 'Uwaga')}: {w}")
    return "\n".join(lines)
