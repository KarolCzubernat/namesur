"""Reguły walidacji i kanonizacji specyficzne dla dostawców poczty."""

from __future__ import annotations

import re
from dataclasses import dataclass

from namesur.domains import (
    MICROSOFT_DOMAINS,
    MICROSOFT_REGIONAL_DOMAINS,
    PROTON_DOMAINS,
    TUTA_DOMAINS,
)


@dataclass(frozen=True)
class ProviderRule:
    """Zbiór reguł walidacji i kanonizacji części lokalnej dla dostawcy poczty."""

    name: str
    min_length: int = 1
    max_length: int = 64
    allowed_re: re.Pattern[str] = re.compile(r"^[a-z0-9._-]+$")
    ignore_dots: bool = False
    ignore_all_separators: bool = False  # Proton: . - _ przezroczyste
    strip_plus_tag: bool = False         # subadresowanie +tag
    must_start_alnum: bool = True
    must_end_alnum: bool = True
    disallow_consecutive_separators: bool = True


_SEPARATORS = frozenset("._-")
_CONSECUTIVE_SEP_RE = re.compile(r"[._-]{2,}")

DEFAULT_RFC_RULE = ProviderRule(
    name="rfc-default",
    min_length=1,
    max_length=64,
    allowed_re=re.compile(r"^[a-z0-9._-]+$"),
    ignore_dots=False,
    must_start_alnum=True,
    must_end_alnum=True,
    disallow_consecutive_separators=True,
)

GMAIL_RULE = ProviderRule(
    name="gmail",
    min_length=6,
    max_length=30,
    allowed_re=re.compile(r"^[a-z0-9.]+$"),
    ignore_dots=True,
    strip_plus_tag=True,
    must_start_alnum=True,
    must_end_alnum=True,
    disallow_consecutive_separators=True,
)

# Proton Mail (wyłącznie 4 główne domeny, nie własne domeny hostowane na Protonie):
# kropki, myślniki, podkreślniki i +tag są przezroczyste w obrębie jednej domeny.
PROTON_RULE = ProviderRule(
    name="proton",
    min_length=1,
    max_length=40,
    allowed_re=re.compile(r"^[a-z0-9._-]+$"),
    ignore_dots=False,
    ignore_all_separators=True,
    strip_plus_tag=True,
    must_start_alnum=True,
    must_end_alnum=True,
    disallow_consecutive_separators=True,
)

# Tuta: kropki, myślniki i podkreślniki są znaczące!
TUTA_RULE = ProviderRule(
    name="tuta",
    min_length=3,
    max_length=64,
    allowed_re=re.compile(r"^[a-z0-9._-]+$"),
    ignore_dots=False,
    ignore_all_separators=False,
    strip_plus_tag=False,
    must_start_alnum=True,
    must_end_alnum=True,
    disallow_consecutive_separators=True,
)

# Microsoft Consumer: kropki są znaczące! Usuwamy wyłącznie +tag.
MICROSOFT_RULE = ProviderRule(
    name="microsoft",
    min_length=1,
    max_length=64,
    allowed_re=re.compile(r"^[a-z0-9._-]+$"),
    ignore_dots=False,
    ignore_all_separators=False,
    strip_plus_tag=True,
    must_start_alnum=True,
    must_end_alnum=True,
    disallow_consecutive_separators=True,
)

_PL_PORTAL_WP = ProviderRule(
    name="wp",
    min_length=3,
    max_length=32,
    allowed_re=re.compile(r"^[a-z0-9._-]+$"),
    must_start_alnum=True,
    must_end_alnum=True,
    disallow_consecutive_separators=True,
)

_PL_PORTAL_ONET = ProviderRule(
    name="onet",
    min_length=3,
    max_length=32,
    allowed_re=re.compile(r"^[a-z0-9._-]+$"),
    must_start_alnum=True,
    must_end_alnum=True,
    disallow_consecutive_separators=True,
)

_PL_PORTAL_INTERIA = ProviderRule(
    name="interia",
    min_length=3,
    max_length=30,
    allowed_re=re.compile(r"^[a-z0-9._-]+$"),
    must_start_alnum=True,
    must_end_alnum=True,
    disallow_consecutive_separators=True,
)

_PL_PORTAL_O2 = ProviderRule(
    name="o2",
    min_length=3,
    max_length=30,
    allowed_re=re.compile(r"^[a-z0-9._-]+$"),
    must_start_alnum=True,
    must_end_alnum=True,
    disallow_consecutive_separators=True,
)

_APPLE_RULE = ProviderRule(
    name="apple-icloud",
    min_length=3,
    max_length=32,
    allowed_re=re.compile(r"^[a-z0-9._-]+$"),
    must_start_alnum=True,
    must_end_alnum=True,
    disallow_consecutive_separators=True,
)

PROVIDER_RULES: dict[str, ProviderRule] = {
    "gmail.com": GMAIL_RULE,
    "googlemail.com": GMAIL_RULE,
    # Apple / iCloud
    "icloud.com": _APPLE_RULE,
    "me.com": _APPLE_RULE,
    "mac.com": _APPLE_RULE,
    # Grupa Wirtualna Polska / o2
    "wp.pl": _PL_PORTAL_WP,
    "o2.pl": _PL_PORTAL_O2,
    "tlen.pl": _PL_PORTAL_O2,
    "go2.pl": _PL_PORTAL_O2,
    "prokonto.pl": _PL_PORTAL_O2,
    # Grupa Onet
    "onet.pl": _PL_PORTAL_ONET,
    "poczta.onet.pl": _PL_PORTAL_ONET,
    "op.pl": _PL_PORTAL_ONET,
    "vp.pl": _PL_PORTAL_ONET,
    "onet.eu": _PL_PORTAL_ONET,
    "onet.com.pl": _PL_PORTAL_ONET,
    "poczta.onet.eu": _PL_PORTAL_ONET,
    "spoko.pl": _PL_PORTAL_ONET,
    "autograf.pl": _PL_PORTAL_ONET,
    "amorki.pl": _PL_PORTAL_ONET,
    "buziaczek.pl": _PL_PORTAL_ONET,
    # Grupa Interia
    "interia.pl": _PL_PORTAL_INTERIA,
    "interia.eu": _PL_PORTAL_INTERIA,
    "poczta.fm": _PL_PORTAL_INTERIA,
    "int.pl": _PL_PORTAL_INTERIA,
    "vip.interia.pl": _PL_PORTAL_INTERIA,
    "intmail.pl": _PL_PORTAL_INTERIA,
    "interia.com": _PL_PORTAL_INTERIA,
    "interiowy.pl": _PL_PORTAL_INTERIA,
    # Pozostałe polskie
    "gazeta.pl": _PL_PORTAL_WP,
    "neostrada.pl": _PL_PORTAL_WP,
    **{dom: PROTON_RULE for dom in PROTON_DOMAINS},
    **{dom: TUTA_RULE for dom in TUTA_DOMAINS},
    **{dom: MICROSOFT_RULE for dom in MICROSOFT_DOMAINS},
    **{dom: MICROSOFT_RULE for dom in MICROSOFT_REGIONAL_DOMAINS},
}


def get_provider_rule(domain: str) -> ProviderRule:
    """Zwraca regułę walidacji dla podanej domeny lub domyślną regułę RFC."""
    return PROVIDER_RULES.get(domain.lower(), DEFAULT_RFC_RULE)


def is_valid_local_part(
    local_part: str,
    domain: str,
    validate_providers: bool = True,
) -> bool:
    """Sprawdza, czy część lokalna spełnia reguły RFC oraz ograniczenia dostawcy."""
    if not local_part:
        return False

    if not validate_providers:
        # Nawet bez reguł dostawców odrzucamy skrajnie błędne przypadki (puste/za długie/..)
        return len(local_part) <= 64 and ".." not in local_part

    rule = get_provider_rule(domain)

    if not rule.allowed_re.match(local_part):
        return False

    if rule.must_start_alnum and local_part[0] in _SEPARATORS:
        return False

    if rule.must_end_alnum and local_part[-1] in _SEPARATORS:
        return False

    if ".." in local_part:
        return False

    if rule.disallow_consecutive_separators and _CONSECUTIVE_SEP_RE.search(local_part):
        return False

    # W Gmailu długość (6-30) liczona jest bez kropek.
    effective_length = (
        len(local_part.replace(".", "")) if rule.ignore_dots else len(local_part)
    )
    if effective_length < rule.min_length or effective_length > rule.max_length:
        return False

    return True


def canonical_local_part(
    local_part: str,
    domain: str,
    validate_providers: bool = True,
) -> str:
    """Zwraca klucz kanoniczny do deduplikacji (per dostawca).

    - Gmail: usuwa ``+tag`` i kropki ``.``.
    - Proton Mail (4 główne domeny): usuwa ``+tag`` oraz ``.``, ``-``, ``_``.
    - Microsoft (główne i regionalne): usuwa wyłącznie ``+tag`` (kropki znaczące!).
    - Tuta: kropki, myślniki i podkreślniki są znaczące.
    """
    lowered = local_part.lower()
    if not validate_providers:
        return lowered

    rule = get_provider_rule(domain)
    if rule.strip_plus_tag and "+" in lowered:
        lowered = lowered.split("+", 1)[0]
    if rule.ignore_all_separators:
        lowered = lowered.replace(".", "").replace("-", "").replace("_", "")
    elif rule.ignore_dots:
        lowered = lowered.replace(".", "")
    return lowered
