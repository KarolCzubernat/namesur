"""Predefiniowane listy domen (presety), grupy Proton/Tuta/Microsoft i walidacja."""

from __future__ import annotations

import re

from namesur.normalize import normalize_text, split_raw_values

# ── Proton Mail (4 główne domeny) ────────────────────────────────────────────
PROTON_DOMAINS: tuple[str, ...] = (
    "proton.me",
    "protonmail.com",
    "protonmail.ch",
    "pm.me",
)

# Aliasy losowe Proton Pass / SimpleLogin — WYŁĄCZONE z domyślnych presetów!
# Służą wyłącznie do rozpoznawania w analizie lub jawnego podania ręcznego (-d).
PROTON_ALIAS_DOMAINS: tuple[str, ...] = (
    "passmail.com",
    "passmail.net",
    "passinbox.com",
    "passfwd.com",
    "simplelogin.com",
    "simplelogin.fr",
    "aleeas.com",
    "slmails.com",
    "silomails.com",
    "slmail.me",
    "8alias.com",
    "8shield.net",
    "dralias.com",
)

# ── Tuta / dawniej Tutanota (6 oficjalnych domen) ────────────────────────────
TUTA_DOMAINS: tuple[str, ...] = (
    "tuta.com",
    "tuta.io",
    "tutamail.com",
    "tutanota.com",
    "tutanota.de",
    "keemail.me",
)

# ── Microsoft Consumer (główne) ──────────────────────────────────────────────
MICROSOFT_DOMAINS: tuple[str, ...] = (
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "windowslive.com",
)

# ── Microsoft Regional (osobny preset rozszerzony — poza `global` i `all`) ───
OUTLOOK_REGIONAL_DOMAINS: tuple[str, ...] = (
    "outlook.at",
    "outlook.be",
    "outlook.cl",
    "outlook.co.id",
    "outlook.co.il",
    "outlook.co.th",
    "outlook.com.ar",
    "outlook.com.au",
    "outlook.com.br",
    "outlook.com.gr",
    "outlook.com.pe",
    "outlook.com.tr",
    "outlook.com.vn",
    "outlook.cz",
    "outlook.de",
    "outlook.dk",
    "outlook.es",
    "outlook.fr",
    "outlook.hu",
    "outlook.ie",
    "outlook.in",
    "outlook.it",
    "outlook.jp",
)

HOTMAIL_REGIONAL_DOMAINS: tuple[str, ...] = (
    "hotmail.be",
    "hotmail.ca",
    "hotmail.ch",
    "hotmail.cl",
    "hotmail.co.id",
    "hotmail.co.il",
    "hotmail.co.in",
    "hotmail.co.kr",
    "hotmail.co.th",
    "hotmail.co.uk",
    "hotmail.co.za",
    "hotmail.com.ar",
    "hotmail.com.au",
    "hotmail.com.br",
    "hotmail.com.hk",
    "hotmail.com.mx",
    "hotmail.com.tr",
    "hotmail.com.tw",
    "hotmail.cz",
    "hotmail.de",
    "hotmail.dk",
    "hotmail.es",
    "hotmail.fi",
    "hotmail.fr",
    "hotmail.gr",
    "hotmail.it",
    "hotmail.jp",
)

LIVE_REGIONAL_DOMAINS: tuple[str, ...] = (
    "live.at",
    "live.be",
    "live.ca",
    "live.cl",
    "live.cn",
    "live.co.uk",
    "live.co.za",
    "live.com.ar",
    "live.com.au",
    "live.com.mx",
    "live.com.my",
    "live.com.pt",
    "live.com.sg",
    "live.de",
    "live.dk",
    "live.fi",
    "live.fr",
    "live.hk",
    "live.ie",
    "live.in",
    "live.it",
    "live.jp",
    "live.nl",
    "live.no",
    "live.ph",
    "live.ru",
    "live.se",
)

# Podlista wymagająca ostrożności (wyłącznie przy jawnym `microsoft_regional` / MX)
UNVERIFIED_REGIONAL_DOMAINS: tuple[str, ...] = (
    "hotmail.pl",
    "hotmail.pt",
    "hotmail.ro",
    "hotmail.rs",
    "hotmail.ru",
)

# Dodatkowe regionalne poza bazową listą — łatwe miejsce do rozbudowy po weryfikacji MX
EXTRA_REGIONAL_CANDIDATES: tuple[str, ...] = (
    "outlook.co.nz",
    "outlook.kr",
    "outlook.lv",
    "outlook.my",
    "outlook.ph",
    "outlook.pt",
    "outlook.sa",
    "outlook.sg",
    "outlook.sk",
)

# ── Polskie i globalne ───────────────────────────────────────────────────────
# Najpopularniejsze domeny w Polsce (używane przez --popular-only i preset `pl_popular`)
PL_POPULAR_DOMAINS: tuple[str, ...] = (
    "gmail.com",
    "wp.pl",
    "onet.pl",
    "interia.pl",
    "o2.pl",
    "op.pl",
    "icloud.com",
    "poczta.onet.pl",
    "onet.eu",
    "tlen.pl",
)

# Rzadsze, alternatywne i historyczne polskie domeny pocztowe (pomijane przy --popular-only)
PL_RARE_DOMAINS: tuple[str, ...] = (
    "vp.pl",
    "poczta.fm",
    "interia.eu",
    "int.pl",
    "go2.pl",
    "prokonto.pl",
    "gazeta.pl",
    "vip.interia.pl",
    "onet.com.pl",
    "poczta.onet.eu",
    "spoko.pl",
    "autograf.pl",
    "amorki.pl",
    "buziaczek.pl",
    "intmail.pl",
    "interia.com",
    "interiowy.pl",
    "neostrada.pl",
)

PL_DOMAINS: tuple[str, ...] = (*PL_POPULAR_DOMAINS, *PL_RARE_DOMAINS)

# Najpopularniejsze domeny globalne (poza polskimi portalami)
GLOBAL_POPULAR_DOMAINS: tuple[str, ...] = (
    "gmail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "yahoo.com",
    "icloud.com",
    "proton.me",
    "protonmail.com",
)

def _merge_unique(*groups: tuple[str, ...]) -> tuple[str, ...]:
    seen: dict[str, None] = {}
    for group in groups:
        for domain in group:
            seen.setdefault(domain, None)
    return tuple(seen.keys())


POPULAR_DOMAINS: tuple[str, ...] = _merge_unique(PL_POPULAR_DOMAINS, GLOBAL_POPULAR_DOMAINS)
POPULAR_DOMAINS_SET: frozenset[str] = frozenset(POPULAR_DOMAINS)

PRIVACY_DOMAINS: tuple[str, ...] = _merge_unique(PROTON_DOMAINS, TUTA_DOMAINS)

MICROSOFT_REGIONAL_DOMAINS: tuple[str, ...] = _merge_unique(
    OUTLOOK_REGIONAL_DOMAINS,
    HOTMAIL_REGIONAL_DOMAINS,
    LIVE_REGIONAL_DOMAINS,
    UNVERIFIED_REGIONAL_DOMAINS,
)

GLOBAL_DOMAINS: tuple[str, ...] = (
    "gmail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "yahoo.com",
    "icloud.com",
    *PROTON_DOMAINS,
    *TUTA_DOMAINS,
)

ALL_DOMAINS: tuple[str, ...] = _merge_unique(PL_DOMAINS, GLOBAL_DOMAINS, ("windowslive.com",))
ALL_EXTENDED_DOMAINS: tuple[str, ...] = _merge_unique(ALL_DOMAINS, MICROSOFT_REGIONAL_DOMAINS)

DOMAIN_PRESETS: dict[str, tuple[str, ...]] = {
    "pl": PL_DOMAINS,
    "pl_popular": PL_POPULAR_DOMAINS,
    "popular": POPULAR_DOMAINS,
    "global": GLOBAL_DOMAINS,
    "privacy": PRIVACY_DOMAINS,
    "proton": PROTON_DOMAINS,
    "tuta": TUTA_DOMAINS,
    "microsoft": MICROSOFT_DOMAINS,
    "microsoft_regional": MICROSOFT_REGIONAL_DOMAINS,
    "all": ALL_DOMAINS,
    "all_extended": ALL_EXTENDED_DOMAINS,
}

# Wszystkie znane domeny masowe/publiczne pomijane w zapytaniach domenowych (Hudson Rock, Keybase)
ALL_PUBLIC_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        *ALL_EXTENDED_DOMAINS,
        *PROTON_ALIAS_DOMAINS,
        *EXTRA_REGIONAL_CANDIDATES,
        "googlemail.com",
        "me.com",
        "mac.com",
        "gmx.com",
        "gmx.de",
        "web.de",
        "mail.com",
        "mail.ru",
        "yandex.ru",
        "yandex.com",
        "aol.com",
        "zoho.com",
        "fastmail.com",
        "home.pl",
    }
)

# Priorytety domen przy sortowaniu kolejki do limitowanych API (0 = najwyższy)
_TIER_0_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "wp.pl",
        "onet.pl",
        "interia.pl",
        "o2.pl",
        "op.pl",
        "icloud.com",
        "outlook.com",
        "hotmail.com",
        "proton.me",
        "protonmail.com",
    }
)
_TIER_1_DOMAINS: frozenset[str] = frozenset(
    {
        "googlemail.com",
        "me.com",
        "live.com",
        "msn.com",
        "yahoo.com",
        "protonmail.ch",
        "tuta.io",
        "tutamail.com",
        "tutanota.com",
        "tutanota.de",
        "keemail.me",
        "poczta.onet.pl",
        "onet.eu",
        "tlen.pl",
    }
)
_TIER_2_DOMAINS: frozenset[str] = frozenset(
    {"pm.me", "tuta.com", "windowslive.com", "mac.com", "poczta.fm", "interia.eu"}
)
_UNVERIFIED_SET: frozenset[str] = frozenset(UNVERIFIED_REGIONAL_DOMAINS)
_PROTON_ALIAS_SET: frozenset[str] = frozenset(PROTON_ALIAS_DOMAINS)


def is_rare_domain(domain: str) -> bool:
    """Zwraca True, jeśli domena jest publiczną, ale rzadką/historyczną domeną pocztową."""
    d = domain.strip().lower()
    return d in ALL_PUBLIC_EMAIL_DOMAINS and d not in POPULAR_DOMAINS_SET


def filter_popular_domains(
    domains: list[str] | tuple[str, ...],
    *,
    keep_custom: bool = True,
) -> list[str]:
    """Zostawia wyłącznie najpopularniejsze domeny (oraz opcjonalnie domeny firmowe/własne)."""
    result: list[str] = []
    for raw in domains:
        d = raw.strip().lower()
        if not d:
            continue
        if d in POPULAR_DOMAINS_SET or (keep_custom and d not in ALL_PUBLIC_EMAIL_DOMAINS):
            result.append(d)
    return result

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def is_proton_alias_domain(domain: str) -> bool:
    """Sprawdza, czy domena należy do losowych aliasów Proton Pass / SimpleLogin."""
    return domain.strip().lower() in _PROTON_ALIAS_SET


def domain_priority(domain: str) -> int:
    """Zwraca priorytet domenowy do sortowania kolejki API (0 = najwyższy)."""
    d = domain.strip().lower()
    if d in _TIER_0_DOMAINS:
        return 0
    if d in _TIER_1_DOMAINS:
        return 1
    if d in _TIER_2_DOMAINS:
        return 2
    if d in _UNVERIFIED_SET:
        return 4
    if d in ALL_PUBLIC_EMAIL_DOMAINS:
        return 3
    # Własne/firmowe domeny użytkownika traktujemy wysoko
    return 0


def normalize_domain(raw_domain: str) -> str:
    """Czyści nazwę domeny (małe litery, usunięcie wiodącego `@` i spacji)."""
    return normalize_text(raw_domain).lstrip("@").strip().strip(".")


def is_valid_domain(domain: str) -> bool:
    """Sprawdza podstawową poprawność składniową nazwy domeny."""
    if not domain or len(domain) > 253 or "." not in domain:
        return False
    labels = domain.split(".")
    return all(_DOMAIN_LABEL_RE.match(label) for label in labels)


def resolve_domains(
    preset: str | None = None,
    custom_domains: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    """Zwraca zdeduplikowaną listę domen dla jednego lub wielu presetów (np. `pl,privacy`)."""
    ordered: dict[str, None] = {}

    if preset:
        for raw_key in split_raw_values([preset]):
            key = raw_key.lower().strip()
            if key not in DOMAIN_PRESETS:
                valid = ", ".join(DOMAIN_PRESETS.keys())
                raise ValueError(
                    f"Nieznany preset domen: '{raw_key}'. Dostępne: {valid}."
                )
            for domain in DOMAIN_PRESETS[key]:
                ordered.setdefault(domain, None)

    if custom_domains:
        for raw in split_raw_values(custom_domains):
            domain = normalize_domain(raw)
            if not is_valid_domain(domain):
                raise ValueError(f"Nieprawidłowa nazwa domeny: '{raw}'.")
            ordered.setdefault(domain, None)

    if not ordered:
        return list(DOMAIN_PRESETS["pl"])

    return list(ordered.keys())
