"""Walidacja, kanonizacja, MX (Google Workspace), derivacja nicku i bogate ekstraktory regex."""

from __future__ import annotations

import dataclasses
import json
import re
import urllib.parse
from typing import Any, Callable

from namesur.domains import (
    ALL_PUBLIC_EMAIL_DOMAINS,
    MICROSOFT_DOMAINS,
    MICROSOFT_REGIONAL_DOMAINS,
    PL_DOMAINS,
    PROTON_DOMAINS,
    TUTA_DOMAINS,
    is_proton_alias_domain,
    is_valid_domain,
)
from namesur.normalize import is_common_username
from namesur.providers import canonical_local_part
from namesur.proxy import build_urllib_opener

DNS_GOOGLE_RESOLVE = "https://dns.google/resolve"

_LOCAL_BASIC_RE = re.compile(r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$", re.IGNORECASE)
_GOOGLE_MX_HINTS = ("aspmx.l.google.com", "google.com", "googlemail.com", "smtp.google.com")

# Pospolite/rolnicze części lokalne pomijane w automatycznej derivacji nicku
GENERIC_LOCAL_PARTS: frozenset[str] = frozenset(
    {
        "info",
        "kontakt",
        "contact",
        "biuro",
        "office",
        "admin",
        "administrator",
        "support",
        "help",
        "pomoc",
        "hello",
        "czesc",
        "hej",
        "test",
        "tester",
        "demo",
        "sales",
        "sprzedaz",
        "sklep",
        "shop",
        "store",
        "marketing",
        "press",
        "media",
        "jobs",
        "praca",
        "kariera",
        "noreply",
        "no-reply",
        "mail",
        "email",
        "poczta",
        "postmaster",
        "webmaster",
        "abuse",
        "security",
        "billing",
        "faktury",
        "zamowienia",
        "jan",
        "adam",
        "anna",
        "piotr",
        "pawel",
        "marek",
        "kasia",
        "michal",
        "tomasz",
        "user",
        "guest",
    }
)

# Pola bezwzględnie odrzucane w trybie v2 (zero haseł, hashy, cookies, tokenów!)
_FORBIDDEN_KEYS = (
    "password",
    "passwd",
    "pwd",
    "pass_hash",
    "password_hash",
    "hash_password",
    "cleartext",
    "plaintext",
    "cookie",
    "cookies",
    "session_token",
    "auth_token",
    "access_token",
    "refresh_token",
    "bearer",
    "api_key",
    "api_secret",
    "sha1",
    "sha256_pass",
    "ntlm",
    "bcrypt",
    "credential_raw",
    "stealer_log_raw",
)

# Regexy do wydobywania maksymalnej ilości publicznych metadanych i pivotów
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]},]+", re.IGNORECASE)
_SOCIAL_URL_RE = re.compile(
    r"https?://(?:www\.)?"
    r"(?:github\.com|gitlab\.com|bitbucket\.org|linkedin\.com/in|x\.com|twitter\.com|"
    r"keybase\.io|stackoverflow\.com/users|youtube\.com/@|t\.me|instagram\.com|"
    r"facebook\.com|reddit\.com/user|steamcommunity\.com/(?:id|profiles)|linktr\.ee|"
    r"ko-fi\.com|bsky\.app/profile|mastodon\.social/@|medium\.com/@|dev\.to)"
    r"/[A-Za-z0-9._@\-/]+",
    re.IGNORECASE,
)
_PGP_FPR_RE = re.compile(r"\b[0-9A-F]{40}\b")
_HANDLE_RE = re.compile(r"(?<![a-zA-Z0-9._%+-])@([A-Za-z][A-Za-z0-9_.\-]{2,29})\b")
_NOREPLY_MARKERS = ("noreply", "no-reply", "users.noreply.github.com")

_PROTON_SET = frozenset(PROTON_DOMAINS)
_TUTA_SET = frozenset(TUTA_DOMAINS)
_MS_SET = frozenset((*MICROSOFT_DOMAINS, *MICROSOFT_REGIONAL_DOMAINS))
_PL_SET = frozenset(PL_DOMAINS) - {"gmail.com", "icloud.com"}


def validate_single_email(raw_email: str) -> tuple[str, str, str]:
    """Waliduje składnię adresu e-mail i zwraca `(email_lower, local_part, domain_lower)`."""
    if not raw_email or not isinstance(raw_email, str):
        raise ValueError("Podaj poprawny adres e-mail (np. jan@example.com).")
    cleaned = raw_email.strip()
    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f"Nieprawidłowy adres e-mail (zawiera spacje): '{raw_email}'.")
    if cleaned.count("@") != 1:
        raise ValueError(f"Nieprawidłowy adres e-mail (wymagany dokładnie jeden znak '@'): '{raw_email}'.")

    local_part, raw_domain = cleaned.split("@", 1)
    if not local_part or len(local_part) > 64:
        raise ValueError(f"Nieprawidłowa część lokalna adresu e-mail: '{raw_email}'.")
    if ".." in local_part or local_part.startswith(".") or local_part.endswith("."):
        raise ValueError(f"Nieprawidłowa część lokalna (kropki): '{raw_email}'.")
    if not _LOCAL_BASIC_RE.match(local_part):
        raise ValueError(f"Część lokalna zawiera niedozwolone znaki: '{raw_email}'.")

    # Obsługa IDN (punycode) dla domen z polskimi/międzynarodowymi znakami
    try:
        ascii_domain = raw_domain.strip().strip(".").lower().encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Nieprawidłowa nazwa domeny (IDN): '{raw_domain}'.") from exc

    if not is_valid_domain(ascii_domain):
        raise ValueError(f"Nieprawidłowa nazwa domeny: '{raw_domain}'.")

    normalized_email = f"{local_part}@{ascii_domain}"
    return normalized_email, local_part, ascii_domain


def analyze_email_address(raw_email: str) -> dict[str, Any]:
    """Zwraca pełną analizę lokalną adresu e-mail (rodzina dostawcy, kanon, wariant Gravatara)."""
    email, local_part, domain = validate_single_email(raw_email)
    local_lower = local_part.lower()
    is_alias = is_proton_alias_domain(domain)
    is_public = domain in ALL_PUBLIC_EMAIL_DOMAINS

    if domain in {"gmail.com", "googlemail.com"}:
        family = "google"
    elif is_alias:
        family = "proton_alias"
    elif domain in _PROTON_SET:
        family = "proton"
    elif domain in _TUTA_SET:
        family = "tuta"
    elif domain in _MS_SET:
        family = "microsoft"
    elif domain in {"icloud.com", "me.com", "mac.com"}:
        family = "apple_icloud"
    elif domain in _PL_SET:
        family = "polish_portal"
    elif is_public:
        family = "public_other"
    else:
        family = "corporate"

    canon_local = canonical_local_part(local_lower, domain, validate_providers=True)
    canonical_email = f"{canon_local}@{domain}"

    dotless_variant = ""
    if family == "google" and "." in local_lower:
        dotless_variant = f"{local_lower.replace('.', '')}@{domain}"
    elif family == "proton" and any(ch in local_lower for ch in ".-_"):
        dotless_variant = f"{canon_local}@{domain}"

    notes: list[str] = []
    if family == "google":
        notes.append("Gmail: kropki są ignorowane w kluczu kanonicznym, ale zmieniają hash SHA-256 w Gravatarze.")
    elif family == "proton":
        notes.append("Proton Mail: znaki '.', '-', '_' i '+tag' są przezroczyste (nie dotyczy Gravatara).")
    elif family == "proton_alias":
        notes.append("Wykryto domenę losowego aliasu (Proton Pass / SimpleLogin) — automatyczna derivacja nicku wyłączona.")
    elif family == "tuta":
        notes.append("Tuta: kropki, myślniki i podkreślniki są znaczące.")
    elif family == "microsoft":
        notes.append("Microsoft: kropki są znaczące (usuwane jest tylko '+tag').")
    elif family == "corporate":
        notes.append("Domena własna/firmowa: dostępne sprawdzenia MX (Google Workspace), WHOIS, DNS i B2B.")

    return {
        "email": email.lower(),
        "email_exact": email,
        "local_part": local_lower,
        "domain": domain,
        "provider_family": family,
        "is_public_domain": is_public,
        "is_proton_alias": is_alias,
        "canonical_email": canonical_email,
        "dotless_variant": dotless_variant,
        "notes": notes,
    }


def derive_username_from_email(local_part: str, *, is_proton_alias: bool = False) -> str | None:
    """Wyprowadza bezpieczny nick z części lokalnej lub zwraca `None` dla pospolitych/krótkich."""
    if is_proton_alias:
        return None
    base = local_part.strip().lower()
    if "+" in base:
        base = base.split("+", 1)[0]
    cleaned = base.strip("._-")
    if len(cleaned) < 4:
        return None
    if cleaned in GENERIC_LOCAL_PARTS:
        return None
    # Jeśli forma bez separatorów to pospolity wyraz/rola/imię -> pomiń
    flat = re.sub(r"[._-]+", "", cleaned)
    if flat in GENERIC_LOCAL_PARTS or len(flat) < 4:
        return None
    if is_common_username(cleaned) or is_common_username(flat):
        return None
    return cleaned


def lookup_domain_mx(
    domain: str,
    *,
    timeout: float = 5.0,
    proxy_url: str | None = None,
    opener: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Sprawdza rekordy MX domeny przez `dns.google/resolve` (wykrywa Google Workspace i martwe domeny)."""
    cleaned = domain.strip().lower()
    if not cleaned:
        return {"status": "error", "has_mx": None, "mx_records": [], "is_google_workspace": False, "provider_hint": ""}

    query = urllib.parse.urlencode({"name": cleaned, "type": "MX"})
    url = f"{DNS_GOOGLE_RESOLVE}?{query}"
    req_opener = opener or build_urllib_opener(proxy_url)

    try:
        with req_opener(url, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            data = json.loads(raw)
    except Exception as exc:
        return {
            "status": "error",
            "has_mx": None,
            "mx_records": [],
            "is_google_workspace": False,
            "provider_hint": "",
            "error": str(exc),
        }

    if not isinstance(data, dict):
        return {"status": "error", "has_mx": None, "mx_records": [], "is_google_workspace": False, "provider_hint": ""}

    dns_status = data.get("Status")
    answers = data.get("Answer") if isinstance(data.get("Answer"), list) else []
    mx_records: list[str] = []
    for ans in answers:
        if isinstance(ans, dict) and ans.get("type") == 15:
            val = str(ans.get("data") or "").strip().lower().rstrip(".")
            if val:
                mx_records.append(val)

    has_mx = bool(mx_records) if dns_status == 0 else False
    mx_blob = " ".join(mx_records)
    is_gws = any(hint in mx_blob for hint in _GOOGLE_MX_HINTS)

    hint = ""
    if is_gws:
        hint = "Google / Google Workspace"
    elif "protection.outlook.com" in mx_blob or "outlook.com" in mx_blob:
        hint = "Microsoft 365 / Outlook"
    elif "protonmail.ch" in mx_blob or "proton.me" in mx_blob:
        hint = "Proton Mail"
    elif "tutanota" in mx_blob or "tuta.io" in mx_blob:
        hint = "Tuta"
    elif "icloud.com" in mx_blob:
        hint = "Apple iCloud"
    elif "wp.pl" in mx_blob:
        hint = "Wirtualna Polska"
    elif "onet.pl" in mx_blob:
        hint = "Onet"
    elif "interia.pl" in mx_blob:
        hint = "Interia"
    elif "o2.pl" in mx_blob:
        hint = "o2 / WP"

    return {
        "status": "ok" if has_mx else "no_mx",
        "dns_status": dns_status,
        "has_mx": has_mx,
        "mx_records": mx_records[:10],
        "is_google_workspace": is_gws,
        "provider_hint": hint,
        "dead_domain": not has_mx,
    }


def strip_sensitive_recursive(obj: Any) -> Any:
    """Rekurencyjnie usuwa z dowolnej struktury pola haseł, hashy, cookies i tokenów."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        obj = dataclasses.asdict(obj)
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in {"exposed_field_categories", "data_classes", "categories"}:
                # Nazwy *kategorii* ujawnionych pól są metadanymi (nie wartościami haseł!)
                cleaned[k] = v
                continue
            if any(tok == kl or tok in kl for tok in _FORBIDDEN_KEYS):
                continue
            cleaned[k] = strip_sensitive_recursive(v)
        return cleaned
    if isinstance(obj, list):
        return [strip_sensitive_recursive(x) for x in obj]
    return obj


def _is_noreply(email: str) -> bool:
    low = email.strip().lower()
    return any(marker in low for marker in _NOREPLY_MARKERS)


def extract_rich_artifacts(payload: Any, *, exclude_email: str = "") -> dict[str, list[str]]:
    """Wyciąga regexami maksymalną ilość publicznych tropów z dowolnej odpowiedzi API/snippetu."""
    blob = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False, default=str)
    excl = exclude_email.strip().lower()

    emails: dict[str, None] = {}
    for em in _EMAIL_RE.findall(blob):
        low = em.lower().strip(".,;:")
        if _is_noreply(low) or low == excl:
            continue
        emails.setdefault(low, None)

    social_urls: dict[str, None] = {}
    for u in _SOCIAL_URL_RE.findall(blob):
        social_urls.setdefault(u.rstrip(".,;:"), None)

    urls: dict[str, None] = {}
    domains: dict[str, None] = {}
    for u in _URL_RE.findall(blob):
        clean_u = u.rstrip(".,;:)'\"")
        if not clean_u.lower().startswith(("http://", "https://")):
            continue
        urls.setdefault(clean_u, None)
        host = (urllib.parse.urlparse(clean_u).hostname or "").lower().removeprefix("www.")
        if host and "." in host and host not in ALL_PUBLIC_EMAIL_DOMAINS:
            domains.setdefault(host, None)

    handles: dict[str, None] = {}
    for h in _HANDLE_RE.findall(blob):
        hl = h.lower()
        if hl not in GENERIC_LOCAL_PARTS and len(hl) >= 3:
            handles.setdefault(h, None)

    fingerprints: dict[str, None] = {}
    for fp in _PGP_FPR_RE.findall(blob):
        fingerprints.setdefault(fp, None)

    return {
        "emails": list(emails.keys())[:30],
        "social_urls": list(social_urls.keys())[:40],
        "urls": list(urls.keys())[:40],
        "domains": list(domains.keys())[:25],
        "handles": list(handles.keys())[:25],
        "pgp_fingerprints": list(fingerprints.keys())[:10],
    }
