"""Klient HTTP oparty wyłącznie o urllib z rate limiterem i retry na 502/503."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class HttpResult:
    """Znormalizowany wynik żądania HTTP GET."""

    status_code: int | None
    data: Any = None
    raw_text: str = ""
    error: str = ""
    rate_limited: bool = False


class RateLimitedHttpClient:
    """Wysyła zapytania GET z odstępami per dostawca i backoffem na 502/503."""

    def __init__(
        self,
        user_agent: str,
        timeout: float = 15.0,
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

    def _wait_interval(self, provider: str, min_interval: float) -> None:
        if min_interval <= 0:
            return
        last = self._last_request_at.get(provider)
        if last is not None:
            elapsed = self._clock() - last
            remaining = min_interval - elapsed
            if remaining > 0:
                self._sleep(remaining)
        self._last_request_at[provider] = self._clock()

    def get_json(
        self,
        provider: str,
        url: str,
        min_interval: float = 0.0,
        extra_headers: dict[str, str] | None = None,
    ) -> HttpResult:
        """Wykonuje GET i próbuje sparsować odpowiedź jako JSON."""
        headers = {
            "User-Agent": self.user_agent,
            "Accept": "application/json",
        }
        if extra_headers:
            headers.update(extra_headers)

        attempt = 0
        while True:
            self._wait_interval(provider, min_interval)
            req = urllib.request.Request(url, headers=headers, method="GET")
            try:
                with self._opener(req, timeout=self.timeout) as resp:
                    status = int(getattr(resp, "status", 200))
                    raw = resp.read().decode("utf-8", errors="replace")
                    parsed = _safe_json_loads(raw)
                    return HttpResult(status_code=status, data=parsed, raw_text=raw)

            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                try:
                    raw = exc.read().decode("utf-8", errors="replace")
                except Exception:
                    raw = ""
                finally:
                    try:
                        exc.close()
                    except Exception:
                        pass
                parsed = _safe_json_loads(raw)

                if status == 429:
                    return HttpResult(
                        status_code=429,
                        data=parsed,
                        raw_text=raw,
                        error="Przekroczono limit zapytań (HTTP 429).",
                        rate_limited=True,
                    )

                if status in (502, 503) and attempt < self.max_retries:
                    attempt += 1
                    self._sleep(1.0 * (2 ** (attempt - 1)))
                    continue

                return HttpResult(
                    status_code=status,
                    data=parsed,
                    raw_text=raw,
                    error=f"HTTP {status}: {exc.reason}",
                )

            except urllib.error.URLError as exc:
                if attempt < self.max_retries:
                    attempt += 1
                    self._sleep(0.5 * (2 ** (attempt - 1)))
                    continue
                return HttpResult(
                    status_code=None,
                    error=f"Błąd sieci: {exc.reason}",
                )

            except TimeoutError:
                if attempt < self.max_retries:
                    attempt += 1
                    self._sleep(0.5 * (2 ** (attempt - 1)))
                    continue
                return HttpResult(
                    status_code=None,
                    error=f"Przekroczono timeout ({self.timeout}s).",
                )

            except Exception as exc:
                return HttpResult(
                    status_code=None,
                    error=f"Nieoczekiwany błąd HTTP: {exc}",
                )


def _safe_json_loads(raw: str) -> Any:
    if not raw or not raw.strip():
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None
