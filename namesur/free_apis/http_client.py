"""Wspólny klient HTTP/HTTPS/SOAP (stdlib) z gzip, maskowaniem kluczy i retry 502/503."""

from __future__ import annotations

import gzip
import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass(frozen=True)
class FreeApiResponse:
    """Wynik żądania HTTP z automatycznym maskowaniem sekretów w błędach."""

    status_code: int | None
    text: str = ""
    data: Any = None
    headers: dict[str, str] = field(default_factory=dict)
    error: str = ""
    rate_limited: bool = False
    auth_error: bool = False


def _decode_body(raw_bytes: bytes, headers: dict[str, str]) -> str:
    encoding = headers.get("content-encoding", "").lower()
    if "gzip" in encoding or raw_bytes[:2] == b"\x1f\x8b":
        try:
            raw_bytes = gzip.decompress(raw_bytes)
        except OSError:
            pass
    return raw_bytes.decode("utf-8", errors="replace")


def _safe_json(text: str) -> Any:
    if not text or not text.strip():
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


class FreeApiHttpClient:
    """Obsługuje GET/POST, JSON, XML/SOAP, gzip, proxy i bezpieczne maskowanie błędów."""

    def __init__(
        self,
        user_agent: str = "namesur-osint/1.0 (Python-urllib; free-api-layer)",
        timeout: float = 12.0,
        max_retries: int = 2,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.monotonic,
        opener: Callable[..., Any] | None = None,
        secret_redactor: Callable[[str], str] | None = None,
    ) -> None:
        self.user_agent = user_agent
        self.timeout = timeout
        self.max_retries = max_retries
        self._sleep = sleep_fn
        self._clock = clock_fn
        self._opener = opener or urllib.request.urlopen
        self._redact = secret_redactor or (lambda s: s)
        self._last_request_at: dict[str, float] = {}

    def _wait(self, provider: str, min_interval: float) -> None:
        if min_interval <= 0:
            return
        last = self._last_request_at.get(provider)
        if last is not None:
            rem = min_interval - (self._clock() - last)
            if rem > 0:
                self._sleep(rem)
        self._last_request_at[provider] = self._clock()

    def request(
        self,
        provider: str,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        min_interval: float = 0.0,
        parse_json: bool = True,
    ) -> FreeApiResponse:
        req_headers = {"User-Agent": self.user_agent, "Accept": "application/json"}
        if headers:
            req_headers.update(headers)

        attempt = 0
        while True:
            self._wait(provider, min_interval)
            req = urllib.request.Request(
                url,
                data=body,
                headers=req_headers,
                method=method.upper(),
            )
            try:
                with self._opener(req, timeout=self.timeout) as resp:
                    status = int(getattr(resp, "status", 200))
                    raw_hdrs = getattr(resp, "headers", None)
                    hdrs = {str(k).lower(): str(v) for k, v in raw_hdrs.items()} if raw_hdrs else {}
                    text = _decode_body(resp.read(), hdrs)
                    parsed = _safe_json(text) if parse_json else None
                    return FreeApiResponse(
                        status_code=status,
                        text=text,
                        data=parsed,
                        headers=hdrs,
                    )

            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                hdrs = (
                    {str(k).lower(): str(v) for k, v in exc.headers.items()}
                    if exc.headers
                    else {}
                )
                try:
                    text = _decode_body(exc.read(), hdrs)
                except Exception:
                    text = ""
                finally:
                    try:
                        exc.close()
                    except Exception:
                        pass

                parsed = _safe_json(text) if parse_json else None
                if status == 429:
                    return FreeApiResponse(
                        status_code=429,
                        text=text,
                        data=parsed,
                        headers=hdrs,
                        error=self._redact("HTTP 429: przekroczono limit zapytań."),
                        rate_limited=True,
                    )
                if status in (401, 403):
                    return FreeApiResponse(
                        status_code=status,
                        text=text,
                        data=parsed,
                        headers=hdrs,
                        error=self._redact(f"HTTP {status}: błąd autoryzacji lub ograniczenie planu."),
                        auth_error=True,
                    )
                if status in (502, 503) and attempt < self.max_retries:
                    attempt += 1
                    self._sleep(1.0 * (2 ** (attempt - 1)))
                    continue
                return FreeApiResponse(
                    status_code=status,
                    text=text,
                    data=parsed,
                    headers=hdrs,
                    error=self._redact(f"HTTP {status}: {exc.reason}"),
                )

            except (urllib.error.URLError, TimeoutError) as exc:
                if attempt < self.max_retries:
                    attempt += 1
                    self._sleep(0.5 * (2 ** (attempt - 1)))
                    continue
                return FreeApiResponse(
                    status_code=None,
                    error=self._redact(f"Błąd sieci/timeout: {exc}"),
                )

            except Exception as exc:
                return FreeApiResponse(
                    status_code=None,
                    error=self._redact(f"Nieoczekiwany błąd HTTP: {exc}"),
                )

    def get_json(
        self,
        provider: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        min_interval: float = 0.0,
    ) -> FreeApiResponse:
        return self.request(provider, "GET", url, headers=headers, min_interval=min_interval)

    def post_json(
        self,
        provider: str,
        url: str,
        payload: dict[str, Any],
        *,
        headers: dict[str, str] | None = None,
        min_interval: float = 0.0,
    ) -> FreeApiResponse:
        hdrs = {"Content-Type": "application/json"}
        if headers:
            hdrs.update(headers)
        body = json.dumps(payload).encode("utf-8")
        return self.request(provider, "POST", url, headers=hdrs, body=body, min_interval=min_interval)
