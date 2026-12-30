"""Lokalny cache SQLite oraz trwały licznik budżetu rolling-window dla API."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

DEFAULT_CACHE_PATH = Path.home() / ".cache" / "namesur_osint" / "leaks_cache.sqlite3"


class LeaksCache:
    """Przechowuje odpowiedzi API, katalogi wycieków i znaczniki czasu zapytań."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path: Path | None = Path(db_path) if db_path is not None else DEFAULT_CACHE_PATH
        self.in_memory_fallback = False
        self._conn = self._open_connection()
        self._init_schema()

    def _open_connection(self) -> sqlite3.Connection:
        if str(self.db_path) == ":memory:":
            return sqlite3.connect(":memory:")

        assert self.db_path is not None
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
                CREATE TABLE IF NOT EXISTS response_cache (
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
                CREATE TABLE IF NOT EXISTS catalog_cache (
                    catalog_name TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    fetched_at REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS request_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider TEXT NOT NULL,
                    requested_at REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_request_log_provider_time
                ON request_log (provider, requested_at)
                """
            )

    def get_response(
        self,
        provider: str,
        cache_key: str,
        ttl_seconds: int,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Zwraca zapisany wynik JSON, jeśli nie wygasł."""
        ts = time.time() if now is None else now
        row = self._conn.execute(
            "SELECT payload, fetched_at FROM response_cache WHERE provider = ? AND cache_key = ?",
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

    def set_response(
        self,
        provider: str,
        cache_key: str,
        payload: dict[str, Any],
        now: float | None = None,
    ) -> None:
        """Zapisuje wynik zapytania do cache."""
        ts = time.time() if now is None else now
        serialized = json.dumps(payload, ensure_ascii=False)
        with self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO response_cache (provider, cache_key, payload, fetched_at)
                VALUES (?, ?, ?, ?)
                """,
                (provider, cache_key, serialized, ts),
            )

    def get_catalog(
        self,
        catalog_name: str,
        ttl_seconds: int,
        now: float | None = None,
    ) -> list[dict[str, Any]] | None:
        """Zwraca zapisany katalog wycieków (lista słowników), jeśli nie wygasł."""
        ts = time.time() if now is None else now
        row = self._conn.execute(
            "SELECT payload, fetched_at FROM catalog_cache WHERE catalog_name = ?",
            (catalog_name,),
        ).fetchone()
        if not row:
            return None
        payload_str, fetched_at = row
        if ttl_seconds > 0 and (ts - float(fetched_at)) > ttl_seconds:
            return None
        try:
            parsed = json.loads(payload_str)
            return parsed if isinstance(parsed, list) else None
        except json.JSONDecodeError:
            return None

    def set_catalog(
        self,
        catalog_name: str,
        entries: list[dict[str, Any]],
        now: float | None = None,
    ) -> None:
        """Zapisuje katalog wycieków do lokalnego cache."""
        ts = time.time() if now is None else now
        serialized = json.dumps(entries, ensure_ascii=False)
        with self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO catalog_cache (catalog_name, payload, fetched_at)
                VALUES (?, ?, ?)
                """,
                (catalog_name, serialized, ts),
            )

    def record_request(self, provider: str, now: float | None = None) -> None:
        """Rejestruje wykonanie zapytania sieciowego w liczniku rolling-window."""
        ts = time.time() if now is None else now
        with self._conn:
            self._conn.execute(
                "INSERT INTO request_log (provider, requested_at) VALUES (?, ?)",
                (provider, ts),
            )
            # Sprzątamy wpisy starsze niż 2 dni, żeby baza nie rosła bez końca
            self._conn.execute(
                "DELETE FROM request_log WHERE requested_at < ?",
                (ts - 2 * 86_400,),
            )

    def count_requests_since(
        self,
        provider: str,
        window_seconds: float,
        now: float | None = None,
    ) -> int:
        """Zlicza zapytania do danego dostawcy w ostatnich `window_seconds` sekundach."""
        ts = time.time() if now is None else now
        row = self._conn.execute(
            "SELECT COUNT(*) FROM request_log WHERE provider = ? AND requested_at >= ?",
            (provider, ts - window_seconds),
        ).fetchone()
        return int(row[0]) if row else 0

    def get_budget_usage(
        self,
        provider: str,
        hourly_limit: int,
        daily_limit: int,
        now: float | None = None,
    ) -> dict[str, int]:
        """Zwraca bieżące wykorzystanie oraz pozostały budżet godzinowy i dzienny."""
        used_hour = self.count_requests_since(provider, 3600.0, now=now)
        used_day = self.count_requests_since(provider, 86_400.0, now=now)
        return {
            "used_last_hour": used_hour,
            "hourly_limit": hourly_limit,
            "remaining_hour": max(0, hourly_limit - used_hour),
            "used_last_day": used_day,
            "daily_limit": daily_limit,
            "remaining_day": max(0, daily_limit - used_day),
        }

    def close(self) -> None:
        """Zamyka połączenie SQLite."""
        self._conn.close()

    def __enter__(self) -> LeaksCache:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.close()
