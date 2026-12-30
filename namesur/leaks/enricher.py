"""Lokalne wzbogacanie metadanych wycieków i deduplikacja incydentów między API."""

from __future__ import annotations

import re
from typing import Any

from namesur.leaks.models import BreachIncident

_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_HTML_TAG_RE = re.compile(r"<[^>]+>")


def normalize_incident_key(value: str) -> str:
    """Tworzy stabilny klucz do łączenia nazw wycieków z różnych źródeł.

    Np. ``"Adobe"``, ``"adobe.com"`` oraz ``"Adobe Systems"`` -> ujednolicone porównanie
    (dla ``adobe.com`` usuwa typowe końcówki TLD ``.com/.net/.org``).
    """
    lowered = value.strip().lower()
    if not lowered:
        return ""
    for suffix in (".com", ".net", ".org", ".io", ".co", ".info", ".biz", ".pl"):
        if lowered.endswith(suffix) and len(lowered) > len(suffix) + 1:
            lowered = lowered[: -len(suffix)]
            break
    return _NON_ALNUM_RE.sub("", lowered)


def strip_html(text: str) -> str:
    """Usuwa proste znaczniki HTML z opisów katalogowych HIBP."""
    if not text:
        return ""
    return " ".join(_HTML_TAG_RE.sub(" ", text).split())


def _merge_unique(existing: list[str], extra: list[str]) -> list[str]:
    seen = {item.lower(): item for item in existing if item}
    for item in extra:
        if item and item.lower() not in seen:
            seen[item.lower()] = item
    return list(seen.values())


class CatalogIndex:
    """Szybki lokalny indeks katalogów HIBP i XposedOrNot (bez zapytań sieciowych)."""

    def __init__(
        self,
        hibp_catalog: list[dict[str, Any]] | None = None,
        xon_catalog: list[dict[str, Any]] | None = None,
    ) -> None:
        self._hibp_by_key: dict[str, dict[str, Any]] = {}
        self._xon_by_key: dict[str, dict[str, Any]] = {}

        for entry in hibp_catalog or []:
            self._index_entry(self._hibp_by_key, entry.get("Name", ""), entry.get("Domain", ""), entry)
            title = entry.get("Title", "")
            if title:
                self._hibp_by_key.setdefault(normalize_incident_key(title), entry)

        for entry in xon_catalog or []:
            self._index_entry(self._xon_by_key, entry.get("breachID", ""), entry.get("domain", ""), entry)

    @staticmethod
    def _index_entry(
        target: dict[str, dict[str, Any]],
        name: str,
        domain: str,
        entry: dict[str, Any],
    ) -> None:
        name_key = normalize_incident_key(name)
        if name_key:
            target.setdefault(name_key, entry)
        domain_key = normalize_incident_key(domain)
        if domain_key:
            target.setdefault(domain_key, entry)

    def lookup_hibp(self, name: str, domain: str = "") -> dict[str, Any] | None:
        key = normalize_incident_key(name)
        if key and key in self._hibp_by_key:
            return self._hibp_by_key[key]
        if domain:
            dkey = normalize_incident_key(domain)
            if dkey and dkey in self._hibp_by_key:
                return self._hibp_by_key[dkey]
        return None

    def lookup_xon(self, name: str, domain: str = "") -> dict[str, Any] | None:
        key = normalize_incident_key(name)
        if key and key in self._xon_by_key:
            return self._xon_by_key[key]
        if domain:
            dkey = normalize_incident_key(domain)
            if dkey and dkey in self._xon_by_key:
                return self._xon_by_key[dkey]
        return None

    def build_and_merge_incidents(
        self,
        leakcheck_sources: list[dict[str, str]],
        xon_breach_names: list[str],
        xon_details: list[dict[str, Any]],
    ) -> list[BreachIncident]:
        """Scala incydenty z LeakCheck i XposedOrNot oraz wzbogaca je lokalnymi katalogami."""
        merged: dict[str, BreachIncident] = {}

        def _get_or_create(name: str, domain: str = "") -> BreachIncident:
            key = normalize_incident_key(name) or normalize_incident_key(domain) or name.lower()
            incident = merged.get(key)
            if incident is None:
                incident = BreachIncident(key=key, name=name, domain=domain)
                merged[key] = incident
            return incident

        def _apply_catalog(incident: BreachIncident) -> None:
            hibp = self.lookup_hibp(incident.name, incident.domain)
            if hibp:
                incident.catalog_enriched = True
                if not incident.title:
                    incident.title = str(hibp.get("Title") or "")
                if not incident.date:
                    incident.date = str(hibp.get("BreachDate") or "")
                if not incident.domain:
                    incident.domain = str(hibp.get("Domain") or "")
                if not incident.description:
                    incident.description = strip_html(str(hibp.get("Description") or ""))
                if incident.records is None:
                    incident.records = hibp.get("PwnCount")
                if incident.verified is None:
                    incident.verified = hibp.get("IsVerified")
                if incident.sensitive is None:
                    incident.sensitive = hibp.get("IsSensitive")
                incident.data_classes = _merge_unique(
                    incident.data_classes,
                    list(hibp.get("DataClasses") or []),
                )
                incident.sources = _merge_unique(incident.sources, ["hibp_catalog"])

            xon = self.lookup_xon(incident.name, incident.domain)
            if xon:
                incident.catalog_enriched = True
                if not incident.date:
                    incident.date = str(xon.get("breachedDate") or "")
                if not incident.domain:
                    incident.domain = str(xon.get("domain") or "")
                if not incident.industry:
                    incident.industry = str(xon.get("industry") or "")
                if not incident.password_risk:
                    incident.password_risk = str(xon.get("passwordRisk") or "")
                if incident.records is None:
                    incident.records = xon.get("exposedRecords")
                if incident.verified is None:
                    incident.verified = xon.get("verified")
                incident.data_classes = _merge_unique(
                    incident.data_classes,
                    list(xon.get("exposedData") or []),
                )

        # 1. Źródła z LeakCheck
        for src in leakcheck_sources:
            name = str(src.get("name") or "").strip()
            if not name:
                continue
            inc = _get_or_create(name)
            date = str(src.get("date") or "").strip()
            if date and not inc.date:
                inc.date = date
            inc.sources = _merge_unique(inc.sources, ["leakcheck"])

        # 2. Szczegóły z XposedOrNot breach-analytics (bogatsze niż sama lista nazw)
        for det in xon_details:
            name = str(det.get("breach") or "").strip()
            if not name:
                continue
            domain = str(det.get("domain") or "").strip()
            inc = _get_or_create(name, domain=domain)
            if not inc.date and det.get("xposed_date"):
                inc.date = str(det["xposed_date"])
            if not inc.domain and domain:
                inc.domain = domain
            if not inc.industry and det.get("industry"):
                inc.industry = str(det["industry"])
            if not inc.description and det.get("details"):
                inc.description = strip_html(str(det["details"]))
            if not inc.password_risk and det.get("password_risk"):
                inc.password_risk = str(det["password_risk"])
            if inc.records is None and det.get("xposed_records") is not None:
                inc.records = det["xposed_records"]
            inc.sources = _merge_unique(inc.sources, ["xposedornot"])

        # 3. Nazwy z XposedOrNot check-email
        for name in xon_breach_names:
            cleaned = str(name).strip()
            if not cleaned:
                continue
            inc = _get_or_create(cleaned)
            inc.sources = _merge_unique(inc.sources, ["xposedornot"])

        # 4. Lokalne wzbogacenie katalogowe
        for inc in merged.values():
            _apply_catalog(inc)

        return sorted(merged.values(), key=lambda i: (i.date or "9999", i.name.lower()))
