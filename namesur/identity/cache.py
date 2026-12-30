"""Lokalny cache SQLite (TTL 7 dni) oraz trwałe liczniki budżetów rolling-window."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

DEFAULT_IDENTITY_CACHE_PATH = (
    Path.home() / ".cache" / "namesur_osint" / "identity_cache.sqlite3"
)


class IdentityCache:
    """Przechowuje odpowiedzi publicznych API tożsamości i znaczniki czasu zapytań.

    Błędy `429`/`5xx`/sieciowe nigdy nie są zapisywane do cache.
    """

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else DEFAULT_IDENTITY_CACHE_PATH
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
                CREATE TABLE IF NOT EXISTS id_cache (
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
                CREATE TABLE IF NOT EXISTS id_request_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    bucket TEXT NOT NULL,
                    requested_at REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_id_req_bucket_time
                ON id_request_log (bucket, requested_at)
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
            "SELECT payload, fetched_at FROM id_cache WHERE provider = ? AND cache_key = ?",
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
                INSERT OR REPLACE INTO id_cache (provider, cache_key, payload, fetched_at)
                VALUES (?, ?, ?, ?)
                """,
                (provider, cache_key, json.dumps(payload, ensure_ascii=False), ts),
            )

    def record_request(self, bucket: str, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        with self._conn:
            self._conn.execute(
                "INSERT INTO id_request_log (bucket, requested_at) VALUES (?, ?)",
                (bucket, ts),
            )
            self._conn.execute(
                "DELETE FROM id_request_log WHERE requested_at < ?",
                (ts - 2 * 86_400,),
            )

    def count_requests(self, bucket: str, window_seconds: float, now: float | None = None) -> int:
        ts = time.time() if now is None else now
        row = self._conn.execute(
            "SELECT COUNT(*) FROM id_request_log WHERE bucket = ? AND requested_at >= ?",
            (bucket, ts - window_seconds),
        ).fetchone()
        return int(row[0]) if row else 0

    def get_budget(
        self,
        bucket: str,
        limit: int,
        window_seconds: float,
        now: float | None = None,
    ) -> dict[str, int]:
        used = self.count_requests(bucket, window_seconds, now=now)
        return {
            "used": used,
            "limit": limit,
            "remaining": max(0, limit - used),
            "window_seconds": int(window_seconds),
        }

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> IdentityCache:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.close()
