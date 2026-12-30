"""Klient HTTP (urllib) z odczytem nagłówków rate-limit i retry na 502/503."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass(frozen=True)
class IdentityHttpResponse:
    """Wynik żądania GET wraz z surowym tekstem, JSON-em i nagłówkami."""

    status_code: int | None
    text: str = ""
    data: Any = None
    headers: dict[str, str] = field(default_factory=dict)
    error: str = ""
    rate_limited: bool = False

    def header_int(self, *names: str) -> int | None:
        for name in names:
            raw = self.headers.get(name.lower())
            if raw is None:
                continue
            try:
                return int(raw.strip())
            except ValueError:
                continue
        return None


def _normalize_headers(raw_headers: Any) -> dict[str, str]:
    if not raw_headers:
        return {}
    try:
        return {str(k).lower(): str(v) for k, v in raw_headers.items()}
    except Exception:
        return {}


class IdentityHttpClient:
    """Wysyła GET z `User-Agent`, odstępami per pula i retry dla 502/503."""

    def __init__(
        self,
        user_agent: str,
        timeout: float = 10.0,
        max_retries: int = 2,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.monotonic,
        opener: Callable[..., Any] | None = None,
    ) -> None:
        self.user_agent = user_agent
        self.timeout = timeout
        self.max_retries = max_retries
        self._sleep = sleep_fn
        self._clock = clock_fn
        self._opener = opener or urllib.request.urlopen
        self._last_request_at: dict[str, float] = {}

    def _wait_interval(self, bucket: str, min_interval: float) -> None:
        if min_interval <= 0:
            return
        last = self._last_request_at.get(bucket)
        if last is not None:
            remaining = min_interval - (self._clock() - last)
            if remaining > 0:
                self._sleep(remaining)
        self._last_request_at[bucket] = self._clock()

    def get(
        self,
        bucket: str,
        url: str,
        accept: str = "application/json",
        min_interval: float = 0.0,
        parse_json: bool = True,
    ) -> IdentityHttpResponse:
        headers = {
            "User-Agent": self.user_agent,
            "Accept": accept,
        }
        attempt = 0

        while True:
            self._wait_interval(bucket, min_interval)
            req = urllib.request.Request(url, headers=headers, method="GET")
            try:
                with self._opener(req, timeout=self.timeout) as resp:
                    status = int(getattr(resp, "status", 200))
                    raw = resp.read().decode("utf-8", errors="replace")
                    hdrs = _normalize_headers(getattr(resp, "headers", None))
                    parsed = _safe_json(raw) if parse_json else None
                    return IdentityHttpResponse(
                        status_code=status,
                        text=raw,
                        data=parsed,
                        headers=hdrs,
                    )

            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                hdrs = _normalize_headers(getattr(exc, "headers", None))
                try:
                    raw = exc.read().decode("utf-8", errors="replace")
                except Exception:
                    raw = ""
                finally:
                    try:
                        exc.close()
                    except Exception:
                        pass

                parsed = _safe_json(raw) if parse_json else None
                if status == 429:
                    return IdentityHttpResponse(
                        status_code=429,
                        text=raw,
                        data=parsed,
                        headers=hdrs,
                        error="Przekroczono limit zapytań (HTTP 429).",
                        rate_limited=True,
                    )

                # GitHub/GitLab mogą sygnalizować wyczerpanie limitu przez 403 + Remaining: 0
                remaining = None
                for hname in ("x-ratelimit-remaining", "ratelimit-remaining"):
                    if hname in hdrs:
                        try:
                            remaining = int(hdrs[hname].strip())
                            break
                        except ValueError:
                            pass
                if status == 403 and remaining == 0:
                    return IdentityHttpResponse(
                        status_code=403,
                        text=raw,
                        data=parsed,
                        headers=hdrs,
                        error="Wyczerpano limit API (HTTP 403, Remaining=0).",
                        rate_limited=True,
                    )

                if status in (502, 503) and attempt < self.max_retries:
                    attempt += 1
                    self._sleep(1.0 * (2 ** (attempt - 1)))
                    continue

                return IdentityHttpResponse(
                    status_code=status,
                    text=raw,
                    data=parsed,
                    headers=hdrs,
                    error=f"HTTP {status}: {exc.reason}",
                )

            except (urllib.error.URLError, TimeoutError) as exc:
                if attempt < self.max_retries:
                    attempt += 1
                    self._sleep(0.5 * (2 ** (attempt - 1)))
                    continue
                return IdentityHttpResponse(
                    status_code=None,
                    error=f"Błąd sieci/timeout: {exc}",
                )

            except Exception as exc:
                return IdentityHttpResponse(
                    status_code=None,
                    error=f"Nieoczekiwany błąd HTTP: {exc}",
                )


def _safe_json(raw: str) -> Any:
    if not raw or not raw.strip():
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None
