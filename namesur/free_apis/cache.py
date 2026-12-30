"""Lokalny cache SQLite oraz trwałe liczniki budżetu (rolling + one-time starter)."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from namesur.free_apis.registry import ApiServiceSpec

DEFAULT_FREE_API_CACHE_PATH = (
    Path.home() / ".cache" / "namesur_osint" / "free_api_cache.sqlite3"
)


class FreeApiCache:
    """Przechowuje odpowiedzi (łącznie z `not_found`) oraz zużycie budżetów."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else DEFAULT_FREE_API_CACHE_PATH
        self.in_memory_fallback = False
        self._conn = self._open_connection()
        self._init_schema()

    def _open_connection(self) -> sqlite3.Connection:
        if str(self.db_path) == ":memory:":
            return sqlite3.connect(":memory:")
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            return sqlite3.connect(str(self.db_path))
        except (OSError, sqlite3.Error):
            self.in_memory_fallback = True
            return sqlite3.connect(":memory:")

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS api_cache (
                    provider TEXT NOT NULL,
                    cache_key TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    fetched_at REAL NOT NULL,
                    PRIMARY KEY (provider, cache_key)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS api_usage (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider TEXT NOT NULL,
                    used_at REAL NOT NULL,
                    credits REAL NOT NULL DEFAULT 1.0
                )
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_api_usage_provider_time
                ON api_usage (provider, used_at)
                """
            )

    def get(
        self,
        provider: str,
        cache_key: str,
        ttl_seconds: int,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        ts = time.time() if now is None else now
        row = self._conn.execute(
            "SELECT payload, fetched_at FROM api_cache WHERE provider = ? AND cache_key = ?",
            (provider, cache_key),
        ).fetchone()
        if not row:
            return None
        payload_str, fetched_at = row
        if ttl_seconds > 0 and (ts - float(fetched_at)) > ttl_seconds:
            return None
        try:
            parsed = json.loads(payload_str)
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None

    def set(
        self,
        provider: str,
        cache_key: str,
        payload: dict[str, Any],
        now: float | None = None,
    ) -> None:
        ts = time.time() if now is None else now
        with self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO api_cache (provider, cache_key, payload, fetched_at)
                VALUES (?, ?, ?, ?)
                """,
                (provider, cache_key, json.dumps(payload, ensure_ascii=False), ts),
            )

    def record_usage(
        self,
        provider: str,
        credits: float = 1.0,
        now: float | None = None,
    ) -> None:
        ts = time.time() if now is None else now
        with self._conn:
            self._conn.execute(
                "INSERT INTO api_usage (provider, used_at, credits) VALUES (?, ?, ?)",
                (provider, ts, float(credits)),
            )

    def sum_usage(
        self,
        provider: str,
        window_seconds: float | None = None,
        now: float | None = None,
    ) -> float:
        if window_seconds is None:
            row = self._conn.execute(
                "SELECT COALESCE(SUM(credits), 0) FROM api_usage WHERE provider = ?",
                (provider,),
            ).fetchone()
        else:
            ts = time.time() if now is None else now
            row = self._conn.execute(
                "SELECT COALESCE(SUM(credits), 0) FROM api_usage WHERE provider = ? AND used_at >= ?",
                (provider, ts - window_seconds),
            ).fetchone()
        return float(row[0]) if row else 0.0

    def has_quota(self, spec: ApiServiceSpec, now: float | None = None) -> tuple[bool, str]:
        if spec.total_starter is not None:
            used_total = self.sum_usage(spec.id, None, now=now)
            if used_total >= spec.total_starter:
                return False, f"Wyczerpano jednorazową pulę {spec.id} ({int(used_total)}/{spec.total_starter})."
        if spec.per_month is not None:
            used_m = self.sum_usage(spec.id, 30 * 86_400.0, now=now)
            if used_m >= spec.per_month:
                return False, f"Wyczerpano miesięczny limit {spec.id} ({int(used_m)}/{spec.per_month})."
        if spec.per_day is not None:
            used_d = self.sum_usage(spec.id, 86_400.0, now=now)
            if used_d >= spec.per_day:
                return False, f"Wyczerpano dzienny limit {spec.id} ({int(used_d)}/{spec.per_day})."
        if spec.per_hour is not None:
            used_h = self.sum_usage(spec.id, 3600.0, now=now)
            if used_h >= spec.per_hour:
                return False, f"Wyczerpano godzinowy limit {spec.id} ({int(used_h)}/{spec.per_hour})."
        if spec.per_min is not None:
            used_min = self.sum_usage(spec.id, 60.0, now=now)
            if used_min >= spec.per_min:
                return False, f"Wyczerpano minutowy limit {spec.id} ({int(used_min)}/{spec.per_min})."
        return True, ""

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> FreeApiCache:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.close()
