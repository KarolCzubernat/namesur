"""Obsługa pojedynczego opcjonalnego proxy (HTTP/HTTPS/SOCKS5) bez rotacji IP."""

from __future__ import annotations

import os
import urllib.parse
import urllib.request
from typing import Any, Callable


class ProxyConfigurationError(ValueError):
    """Błąd konfiguracji lub brak opcjonalnej biblioteki dla proxy SOCKS5."""


def get_effective_proxy(explicit_proxy: str | None = None) -> str | None:
    """Zwraca jawne `--proxy` albo wartość ze standardowych zmiennych środowiskowych."""
    if explicit_proxy and explicit_proxy.strip():
        return explicit_proxy.strip()
    for var in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        val = os.environ.get(var, "").strip()
        if val:
            return val
    return None


def validate_proxy_url(proxy_url: str) -> str:
    """Sprawdza schemat URL pojedynczego proxy."""
    cleaned = proxy_url.strip()
    parsed = urllib.parse.urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https", "socks5", "socks5h"}:
        raise ProxyConfigurationError(
            f"Nieobsługiwany schemat proxy: '{parsed.scheme}'. "
            "Dozwolone: http://, https://, socks5://, socks5h://."
        )
    if not parsed.hostname:
        raise ProxyConfigurationError(f"Brak nazwy hosta w adresie proxy: '{cleaned}'.")
    return cleaned


def build_urllib_opener(proxy_url: str | None = None) -> Callable[..., Any]:
    """Tworzy funkcję `opener(req, timeout=...)` zgodną z `urllib.request.urlopen`.

    - Bez `proxy_url`: używa domyślnego `urllib.request.urlopen` (respektuje `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`).
    - Dla `http://` / `https://`: używa standardowego `urllib.request.ProxyHandler`.
    - Dla `socks5://` / `socks5h://`: leniwie ładuje opcjonalne `PySocks` (`socks`).
    """
    if not proxy_url:
        return urllib.request.urlopen

    validated = validate_proxy_url(proxy_url)
    parsed = urllib.parse.urlparse(validated)
    scheme = parsed.scheme.lower()

    if scheme in {"http", "https"}:
        handler = urllib.request.ProxyHandler({"http": validated, "https": validated})
        opener = urllib.request.build_opener(handler)
        return opener.open

    # SOCKS5 wymaga opcjonalnego pakietu PySocks (część bazowa zostaje bez zależności)
    try:
        import socks  # type: ignore[import-not-found]
        from sockshandler import SocksiPyHandler  # type: ignore[import-not-found]
    except ImportError as exc:
        raise ProxyConfigurationError(
            "Obsługa proxy SOCKS5 (socks5:// / socks5h://) wymaga opcjonalnego pakietu PySocks.\n"
            "Zainstaluj go poleceniem: pip install PySocks\n"
            "Alternatywnie użyj pojedynczego proxy HTTP/HTTPS (np. --proxy http://127.0.0.1:8080)."
        ) from exc

    rdns = scheme == "socks5h"
    port = parsed.port or 1080
    handler = SocksiPyHandler(
        socks.SOCKS5,
        parsed.hostname,
        port,
        rdns=rdns,
        username=parsed.username,
        password=parsed.password,
    )
    opener = urllib.request.build_opener(handler)
    return opener.open
