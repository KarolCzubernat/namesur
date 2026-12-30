"""Dostawcy kategorii E: WHOIS, DNS, infrastruktura oraz polskie rejestry CEIDG i GUS REGON."""

from __future__ import annotations

import html
import re
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any

from namesur.domains import ALL_PUBLIC_EMAIL_DOMAINS
from namesur.free_apis.cache import FreeApiCache
from namesur.free_apis.http_client import FreeApiHttpClient
from namesur.free_apis.keys import KeyStore
from namesur.free_apis.providers_core_serp import _check_cache_and_quota, _store_cache
from namesur.free_apis.registry import API_REGISTRY

_NIP_RE = re.compile(r"^\d{10}$")
_REGON_RE = re.compile(r"^(?:\d{9}|\d{14})$")


def _is_corporate_domain(domain: str) -> bool:
    d = domain.strip().lower()
    return bool(d) and d not in ALL_PUBLIC_EMAIL_DOMAINS


class WhoisFreaksClient:
    """WhoisFreaks History + Reverse WHOIS (pula jednorazowa 500, tylko domeny firmowe)."""

    spec_id = "whoisfreaks"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def historical_whois(self, domain: str) -> dict[str, Any]:
        d = domain.strip().lower()
        if not _is_corporate_domain(d):
            return {"provider": self.spec_id, "status": "skipped_public_domain", "domain": d, "from_cache": False, "credits_used": 0.0}
        cache_key = f"hist:{d}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        params = urllib.parse.urlencode(
            {"apiKey": str(self.keys.get("WHOISFREAKS_API_KEY")), "whois": "historical", "domainName": d}
        )
        resp = self.http.get_json(self.spec_id, f"https://api.whoisfreaks.com/v1.0/whois?{params}", min_interval=spec.min_interval)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        records = resp.data.get("whois_domains_historical") or []
        emails: dict[str, None] = {}
        orgs: dict[str, None] = {}
        for rec in records if isinstance(records, list) else []:
            if not isinstance(rec, dict):
                continue
            for section in ("registrant_contact", "administrative_contact", "technical_contact"):
                sec = rec.get(section) or {}
                if isinstance(sec, dict):
                    em = str(sec.get("email_address") or "").strip().lower()
                    if em and "@" in em:
                        emails.setdefault(em, None)
                    org = str(sec.get("company") or sec.get("name") or "").strip()
                    if org:
                        orgs.setdefault(org, None)
        payload = {
            "provider": self.spec_id,
            "status": "hit" if (records or emails) else "not_found",
            "domain": d,
            "records_count": len(records) if isinstance(records, list) else 0,
            "emails": list(emails.keys())[:15],
            "organizations": list(orgs.keys())[:10],
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class WhoisXMLClient:
    """WhoisXML History API (fallback dla WhoisFreaks, pula jednorazowa 500)."""

    spec_id = "whoisxml"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def historical_whois(self, domain: str) -> dict[str, Any]:
        d = domain.strip().lower()
        if not _is_corporate_domain(d):
            return {"provider": self.spec_id, "status": "skipped_public_domain", "domain": d, "from_cache": False, "credits_used": 0.0}
        cache_key = f"hist:{d}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        params = urllib.parse.urlencode(
            {"apiKey": str(self.keys.get("WHOISXML_API_KEY")), "domainName": d, "mode": "purchase"}
        )
        resp = self.http.get_json(self.spec_id, f"https://whois-history.whoisxmlapi.com/api/v1?{params}", min_interval=spec.min_interval)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        records = resp.data.get("records") or []
        emails: dict[str, None] = {}
        orgs: dict[str, None] = {}
        for rec in records if isinstance(records, list) else []:
            if not isinstance(rec, dict):
                continue
            for section in ("registrantContact", "administrativeContact", "technicalContact"):
                sec = rec.get(section) or {}
                if isinstance(sec, dict):
                    em = str(sec.get("email") or "").strip().lower()
                    if em and "@" in em:
                        emails.setdefault(em, None)
                    org = str(sec.get("organization") or sec.get("name") or "").strip()
                    if org:
                        orgs.setdefault(org, None)
        payload = {
            "provider": self.spec_id,
            "status": "hit" if (records or emails) else "not_found",
            "domain": d,
            "records_count": len(records) if isinstance(records, list) else 0,
            "emails": list(emails.keys())[:15],
            "organizations": list(orgs.keys())[:10],
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class SecurityTrailsClient:
    """SecurityTrails (50/mies., nagłówek `APIKEY`, tylko domeny firmowe)."""

    spec_id = "securitytrails"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def subdomains(self, domain: str) -> dict[str, Any]:
        d = domain.strip().lower()
        if not _is_corporate_domain(d):
            return {"provider": self.spec_id, "status": "skipped_public_domain", "domain": d, "from_cache": False, "credits_used": 0.0}
        cache_key = f"sub:{d}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        url = f"https://api.securitytrails.com/v1/domain/{urllib.parse.quote(d)}/subdomains"
        resp = self.http.get_json(self.spec_id, url, headers={"APIKEY": str(self.keys.get("SECURITYTRAILS_API_KEY"))}, min_interval=spec.min_interval)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        subs = [str(s) for s in (resp.data.get("subdomains") or [])[:25]]
        payload = {
            "provider": self.spec_id,
            "status": "hit" if subs else "not_found",
            "domain": d,
            "subdomains": subs,
            "subdomain_count": int(resp.data.get("subdomain_count") or len(subs)),
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class ShodanClient:
    """Shodan DNS domain info (100/mies., ~1/s, tylko domeny firmowe)."""

    spec_id = "shodan"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def domain_info(self, domain: str) -> dict[str, Any]:
        d = domain.strip().lower()
        if not _is_corporate_domain(d):
            return {"provider": self.spec_id, "status": "skipped_public_domain", "domain": d, "from_cache": False, "credits_used": 0.0}
        cache_key = f"dns:{d}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        url = f"https://api.shodan.io/dns/domain/{urllib.parse.quote(d)}?key={urllib.parse.quote(str(self.keys.get('SHODAN_API_KEY')))}"
        resp = self.http.get_json(self.spec_id, url, min_interval=spec.min_interval)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        subs = [str(s) for s in (resp.data.get("subdomains") or [])[:25]]
        mx_hosts = [
            str(rec.get("value") or "")
            for rec in (resp.data.get("data") or [])
            if isinstance(rec, dict) and str(rec.get("type") or "").upper() == "MX"
        ]
        payload = {
            "provider": self.spec_id,
            "status": "hit" if (subs or mx_hosts) else "not_found",
            "domain": d,
            "subdomains": subs,
            "mx_hosts": mx_hosts[:10],
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class VirusTotalClient:
    """VirusTotal v3 (4/min, 500/dzień; WYŁĄCZNIE użytek niekomercyjny!)."""

    spec_id = "virustotal"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def domain_report(self, domain: str) -> dict[str, Any]:
        d = domain.strip().lower()
        if not _is_corporate_domain(d):
            return {"provider": self.spec_id, "status": "skipped_public_domain", "domain": d, "from_cache": False, "credits_used": 0.0}
        cache_key = f"dom:{d}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        url = f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(d)}"
        resp = self.http.get_json(self.spec_id, url, headers={"x-apikey": str(self.keys.get("VIRUSTOTAL_API_KEY"))}, min_interval=spec.min_interval)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        attrs = ((resp.data.get("data") or {}).get("attributes")) or {}
        stats = attrs.get("last_analysis_stats") or {}
        payload = {
            "provider": self.spec_id,
            "status": "hit" if attrs else "not_found",
            "domain": d,
            "reputation": attrs.get("reputation"),
            "registrar": attrs.get("registrar") or "",
            "last_analysis_stats": stats if isinstance(stats, dict) else {},
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class URLScanClient:
    """URLScan.io (~500/dzień, tylko domeny firmowe)."""

    spec_id = "urlscan"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def search_domain(self, domain: str) -> dict[str, Any]:
        d = domain.strip().lower()
        if not _is_corporate_domain(d):
            return {"provider": self.spec_id, "status": "skipped_public_domain", "domain": d, "from_cache": False, "credits_used": 0.0}
        cache_key = f"dom:{d}"
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        url = f"https://urlscan.io/api/v1/search/?q={urllib.parse.quote(f'page.domain:{d}')}&size=10"
        resp = self.http.get_json(self.spec_id, url, headers={"API-Key": str(self.keys.get("URLSCAN_API_KEY"))}, min_interval=spec.min_interval)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        results = resp.data.get("results") or []
        pages = [
            {
                "url": str((r.get("page") or {}).get("url") or ""),
                "ip": str((r.get("page") or {}).get("ip") or ""),
                "server": str((r.get("page") or {}).get("server") or ""),
            }
            for r in results[:10]
            if isinstance(r, dict)
        ]
        payload = {
            "provider": self.spec_id,
            "status": "hit" if pages else "not_found",
            "domain": d,
            "total": int(resp.data.get("total") or len(pages)),
            "pages": pages,
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


class CeidgClient:
    """CEIDG Hurtownia Danych API v2 (JWT Bearer, szukanie po NIP lub imieniu/nazwisku)."""

    spec_id = "ceidg"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def search(self, *, nip: str = "", first_name: str = "", last_name: str = "") -> dict[str, Any]:
        clean_nip = re.sub(r"\D", "", nip)
        params: dict[str, str] = {}
        if clean_nip and _NIP_RE.match(clean_nip):
            params["nip"] = clean_nip
        elif first_name and last_name:
            params["imie"] = first_name.strip()
            params["nazwisko"] = last_name.strip()
        else:
            return {"provider": self.spec_id, "status": "skipped_missing_input", "from_cache": False, "credits_used": 0.0}

        cache_key = "ceidg:" + urllib.parse.urlencode(sorted(params.items()))
        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        spec = API_REGISTRY[self.spec_id]
        url = "https://dane.biznes.gov.pl/api/ceidg/v2/firmy?" + urllib.parse.urlencode(params)
        resp = self.http.get_json(
            self.spec_id,
            url,
            headers={"Authorization": f"Bearer {self.keys.get('CEIDG_API_KEY')}"},
            min_interval=spec.min_interval,
        )
        if resp.status_code == 204:
            payload = {"provider": self.spec_id, "status": "not_found", "companies": []}
            return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)
        if resp.auth_error:
            return {"provider": self.spec_id, "status": "auth_error", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.rate_limited:
            return {"provider": self.spec_id, "status": "rate_limited", "error": resp.error, "from_cache": False, "credits_used": 0.0}
        if resp.status_code != 200 or not isinstance(resp.data, dict):
            return {"provider": self.spec_id, "status": "error", "error": resp.error or f"HTTP {resp.status_code}", "from_cache": False, "credits_used": 0.0}

        companies: list[dict[str, Any]] = []
        for f in (resp.data.get("firmy") or [])[:10]:
            if not isinstance(f, dict):
                continue
            wl = f.get("wlasciciel") if isinstance(f.get("wlasciciel"), dict) else {}
            companies.append(
                {
                    "nazwa": str(f.get("nazwa") or ""),
                    "nip": str(wl.get("nip") or f.get("nip") or ""),
                    "regon": str(wl.get("regon") or f.get("regon") or ""),
                    "status": str(f.get("status") or ""),
                    "email": str(f.get("email") or "").lower(),
                    "www": str(f.get("www") or ""),
                }
            )
        payload = {
            "provider": self.spec_id,
            "status": "hit" if companies else "not_found",
            "companies": companies,
        }
        return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)


def parse_gus_regon_inner_xml(escaped_xml: str) -> list[dict[str, str]]:
    """Parsuje odkodowany wewnętrzny XML odpowiedzi `DaneSzukajPodmioty` GUS REGON."""
    raw = html.unescape(escaped_xml or "").strip()
    if not raw:
        return []
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return []

    items: list[dict[str, str]] = []
    for node in root.findall(".//dane"):
        entry: dict[str, str] = {}
        for child in node:
            tag = child.tag.split("}")[-1]
            if child.text and child.text.strip():
                entry[tag] = child.text.strip()
        if entry:
            items.append(entry)
    return items


class GusRegonClient:
    """GUS REGON BIR1.1 (SOAP/XML: `Zaloguj` -> `sid` -> `DaneSzukajPodmioty` -> `Wyloguj`)."""

    spec_id = "gus_regon"
    ENDPOINT = "https://wyszukiwarkaregon.stat.gov.pl/wsBIR/UslugaBIRzewnPubl.svc"

    def __init__(self, http: FreeApiHttpClient, keys: KeyStore, cache: FreeApiCache | None = None, use_cache: bool = True) -> None:
        self.http = http
        self.keys = keys
        self.cache = cache
        self.use_cache = use_cache

    def _soap_call(self, action: str, body_xml: str, sid: str | None = None) -> str:
        envelope = (
            '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:ns="http://CIS/BIR/PUBL/2014/07" '
            'xmlns:dat="http://CIS/BIR/PUBL/2014/07/DataContract">'
            f'<soap:Header xmlns:wsa="http://www.w3.org/2005/08/addressing">'
            f'<wsa:To>{self.ENDPOINT}</wsa:To>'
            f'<wsa:Action>{action}</wsa:Action>'
            '</soap:Header>'
            f'<soap:Body>{body_xml}</soap:Body>'
            '</soap:Envelope>'
        )
        headers = {
            "Content-Type": "application/soap+xml; charset=utf-8",
            "Accept": "application/soap+xml, text/xml",
        }
        if sid:
            headers["sid"] = sid
        resp = self.http.request(
            self.spec_id,
            "POST",
            self.ENDPOINT,
            headers=headers,
            body=envelope.encode("utf-8"),
            min_interval=API_REGISTRY[self.spec_id].min_interval,
            parse_json=False,
        )
        if resp.status_code != 200:
            raise RuntimeError(resp.error or f"HTTP {resp.status_code}")
        return resp.text

    @staticmethod
    def _extract_tag(xml_text: str, tag_suffix: str) -> str:
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return ""
        for elem in root.iter():
            if elem.tag.split("}")[-1] == tag_suffix and elem.text:
                return elem.text.strip()
        return ""

    def search_entity(self, *, nip: str = "", regon: str = "") -> dict[str, Any]:
        clean_nip = re.sub(r"\D", "", nip)
        clean_regon = re.sub(r"\D", "", regon)
        param_xml = ""
        cache_key = ""
        if clean_nip and _NIP_RE.match(clean_nip):
            param_xml = f"<dat:Nip>{clean_nip}</dat:Nip>"
            cache_key = f"nip:{clean_nip}"
        elif clean_regon and _REGON_RE.match(clean_regon):
            param_xml = f"<dat:Regon>{clean_regon}</dat:Regon>"
            cache_key = f"regon:{clean_regon}"
        else:
            return {
                "provider": self.spec_id,
                "status": "skipped_missing_input",
                "error": "GUS REGON wymaga podania numeru NIP (10 cyfr) lub REGON (9/14 cyfr).",
                "from_cache": False,
                "credits_used": 0.0,
            }

        cached, quota_err = _check_cache_and_quota(self.spec_id, cache_key, self.cache, self.use_cache)
        if cached:
            return cached
        if quota_err:
            return quota_err

        sid = ""
        try:
            login_xml = self._soap_call(
                "http://CIS/BIR/PUBL/2014/07/IUslugaBIRzewnPubl/Zaloguj",
                f"<ns:Zaloguj><ns:pKluczUzytkownika>{html.escape(str(self.keys.get('GUS_REGON_API_KEY')))}</ns:pKluczUzytkownika></ns:Zaloguj>",
            )
            sid = self._extract_tag(login_xml, "ZalogujResult")
            if not sid:
                return {"provider": self.spec_id, "status": "auth_error", "error": "GUS REGON nie zwrócił sid (sprawdź klucz API).", "from_cache": False, "credits_used": 0.0}

            search_xml = self._soap_call(
                "http://CIS/BIR/PUBL/2014/07/IUslugaBIRzewnPubl/DaneSzukajPodmioty",
                f"<ns:DaneSzukajPodmioty><ns:pParametryWyszukiwania>{param_xml}</ns:pParametryWyszukiwania></ns:DaneSzukajPodmioty>",
                sid=sid,
            )
            inner = self._extract_tag(search_xml, "DaneSzukajPodmiotyResult")
            entities = parse_gus_regon_inner_xml(inner)
            payload = {
                "provider": self.spec_id,
                "status": "hit" if entities else "not_found",
                "entities": entities[:10],
            }
            return _store_cache(self.spec_id, cache_key, payload, self.cache, record_credit=1.0)
        except Exception as exc:
            return {"provider": self.spec_id, "status": "error", "error": str(exc), "from_cache": False, "credits_used": 0.0}
        finally:
            if sid:
                try:
                    self._soap_call(
                        "http://CIS/BIR/PUBL/2014/07/IUslugaBIRzewnPubl/Wyloguj",
                        f"<ns:Wyloguj><ns:pIdentyfikatorSesji>{html.escape(sid)}</ns:pIdentyfikatorSesji></ns:Wyloguj>",
                        sid=sid,
                    )
                except Exception:
                    pass
