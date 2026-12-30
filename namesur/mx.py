"""Opcjonalne, buforowane sprawdzanie rekordów MX przez DNS-over-HTTPS (dns.google).

Używane wyłącznie w trybie sieciowym (nigdy offline) do odsiewania
niezweryfikowanych domen regionalnych (np. `hotmail.pl`).
"""

from __future__ import annotations

import json
import urllib.parse
from typing import Any, Callable

from namesur.proxy import build_urllib_opener

DNS_GOOGLE_RESOLVE = "https://dns.google/resolve"


def check_domain_has_mx(
    domain: str,
    *,
    timeout: float = 5.0,
    proxy_url: str | None = None,
    opener: Callable[..., Any] | None = None,
) -> bool | None:
    """Zwraca True (jest MX), False (brak MX) lub None (błąd sieci/brak odpowiedzi)."""
    cleaned = domain.strip().lower()
    if not cleaned:
        return False

    query = urllib.parse.urlencode({"name": cleaned, "type": "MX"})
    url = f"{DNS_GOOGLE_RESOLVE}?{query}"
    req_opener = opener or build_urllib_opener(proxy_url)

    try:
        with req_opener(url, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            data = json.loads(raw)
    except Exception:
        return None

    if not isinstance(data, dict):
        return None
    if data.get("Status") != 0:
        return False
    answers = data.get("Answer")
    return bool(isinstance(answers, list) and any(isinstance(a, dict) and a.get("type") == 15 for a in answers))
