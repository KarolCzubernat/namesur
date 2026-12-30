"""Samowystarczalny, jednolity raport HTML (zero CDN, zero zewnętrznego JS/CSS, czysta stdlib).

Obsługuje oba tryby:
- v2 (`SingleEmailReport`) — dossier jednego adresu e-mail (oś czasu wycieków,
  alert infostealera, pogrupowane serwisy z `user-scanner`, GHunt, tożsamość i pivoty),
- v1 (`LeaksReport`, `GenerationResult`, `GHuntScanResult`) — ranking kandydatów
  z kartami szczegółów (`<details>`) lub czysta lista wygenerowanych permutacji.

Bezpieczeństwo:
- Wszystkie dane zewnętrzne są escapowane przez `html.escape(..., quote=True)`.
- Linki przepuszczają wyłącznie schematy `http://` i `https://`.
- Raport zawiera wyłącznie metadane (nigdy haseł, hashy, ciasteczek ani tokenów).
"""

from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from namesur.i18n import is_pl, tr, translate_reason_text, translate_status_value

_SLUG_RE = re.compile(r"[^a-z0-9._-]+")
DEFAULT_REPORTS_DIR = "reports"

_CSS = """
:root {
  --bg: #f4f6f9;
  --surface: #ffffff;
  --surface-alt: #f8fafc;
  --ink: #0f172a;
  --muted: #475569;
  --subtle: #64748b;
  --border: #e2e8f0;
  --border-strong: #cbd5e1;
  --accent: #2563eb;
  --accent-soft: #eff6ff;
  --navy: #0f172a;
  --navy-2: #1e293b;
  --ok: #047857;
  --ok-bg: #ecfdf5;
  --ok-bd: #a7f3d0;
  --warn: #b45309;
  --warn-bg: #fffbeb;
  --warn-bd: #fde68a;
  --danger: #b91c1c;
  --danger-bg: #fef2f2;
  --danger-bd: #fecaca;
  --info: #1d4ed8;
  --info-bg: #eff6ff;
  --info-bd: #bfdbfe;
  --radius: 12px;
  --shadow: 0 1px 2px rgba(15, 23, 42, .05), 0 4px 16px rgba(15, 23, 42, .04);
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, "Helvetica Neue", Arial, sans-serif;
  background: var(--bg);
  color: var(--ink);
  line-height: 1.5;
  font-size: 14px;
}
.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  font-size: 0.92em;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.wrap { max-width: 1120px; margin: 0 auto; padding: 24px 20px 56px; }
.hero {
  background: linear-gradient(135deg, var(--navy) 0%, var(--navy-2) 100%);
  color: #f8fafc;
  border-radius: 16px;
  padding: 28px 30px;
  box-shadow: 0 8px 28px rgba(15, 23, 42, .16);
  margin-bottom: 20px;
}
.hero-top {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  margin-bottom: 12px;
}
.brand-pill {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 4px 11px;
  border-radius: 999px;
  background: rgba(255, 255, 255, .12);
  color: #e2e8f0;
  font-size: 12px;
  font-weight: 600;
  letter-spacing: 0.02em;
}
.hero-meta { color: #cbd5e1; font-size: 12px; }
.hero h1 {
  margin: 0 0 8px;
  font-size: 26px;
  font-weight: 700;
  letter-spacing: -0.02em;
  word-break: break-word;
}
.hero-sub {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 18px;
  color: #cbd5e1;
  font-size: 13px;
}
.hero-sub strong { color: #ffffff; font-weight: 600; }
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(158px, 1fr));
  gap: 12px;
  margin-bottom: 20px;
}
.kpi {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 14px 16px;
  box-shadow: var(--shadow);
}
.kpi-label {
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--subtle);
  font-weight: 600;
  margin-bottom: 6px;
}
.kpi-val {
  font-size: 20px;
  font-weight: 700;
  color: var(--ink);
  line-height: 1.2;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 20px 22px;
  box-shadow: var(--shadow);
  margin-bottom: 18px;
}
.card-danger {
  background: var(--danger-bg);
  border-color: var(--danger-bd);
}
.card-warn {
  background: var(--warn-bg);
  border-color: var(--warn-bd);
}
.card-title {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin: 0 0 14px;
  font-size: 16px;
  font-weight: 700;
  color: var(--ink);
}
.card-danger .card-title { color: var(--danger); }
.card-warn .card-title { color: var(--warn); }
.badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
  border: 1px solid transparent;
  white-space: nowrap;
}
.badge-ok { background: var(--ok-bg); color: var(--ok); border-color: var(--ok-bd); }
.badge-warn { background: var(--warn-bg); color: var(--warn); border-color: var(--warn-bd); }
.badge-danger { background: var(--danger-bg); color: var(--danger); border-color: var(--danger-bd); }
.badge-info { background: var(--info-bg); color: var(--info); border-color: var(--info-bd); }
.badge-neutral { background: #f1f5f9; color: var(--muted); border-color: var(--border-strong); }
.chip-list { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
.chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  border-radius: 6px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  color: var(--muted);
  font-size: 12px;
}
.chip a { color: var(--accent); font-weight: 500; }
.reason-list { margin: 0; padding-left: 18px; color: var(--ink); }
.reason-list li { margin: 4px 0; }
.timeline {
  position: relative;
  margin: 4px 0 0;
  padding-left: 22px;
}
.timeline::before {
  content: "";
  position: absolute;
  left: 6px;
  top: 6px;
  bottom: 6px;
  width: 2px;
  background: var(--border-strong);
}
.tl-item {
  position: relative;
  padding: 0 0 16px;
}
.tl-item:last-child { padding-bottom: 0; }
.tl-item::before {
  content: "";
  position: absolute;
  left: -20px;
  top: 6px;
  width: 10px;
  height: 10px;
  border-radius: 50%;
  background: var(--accent);
  border: 2px solid var(--surface);
  box-shadow: 0 0 0 1px var(--accent);
}
.tl-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 4px;
}
.tl-title { font-weight: 700; font-size: 14px; color: var(--ink); }
.tl-meta { font-size: 12px; color: var(--subtle); }
.stealer-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 12px;
}
.stealer-box {
  background: var(--surface);
  border: 1px solid var(--danger-bd);
  border-radius: 10px;
  padding: 12px 14px;
}
.stealer-kv { display: grid; grid-template-columns: 112px 1fr; gap: 4px 10px; font-size: 13px; }
.stealer-kv dt { color: var(--subtle); font-weight: 600; }
.stealer-kv dd { margin: 0; word-break: break-word; }
.cat-group { margin-bottom: 12px; }
.cat-group:last-child { margin-bottom: 0; }
.cat-name {
  font-size: 12px;
  font-weight: 700;
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 0.04em;
  margin-bottom: 5px;
}
.table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 10px; }
table {
  width: 100%;
  border-collapse: collapse;
  background: var(--surface);
  font-size: 13px;
}
th, td {
  padding: 9px 11px;
  text-align: left;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  background: var(--surface-alt);
  color: var(--muted);
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  white-space: nowrap;
}
tr:last-child td { border-bottom: none; }
tbody tr:hover { background: #f8fafc; }
.score-wrap { display: inline-flex; align-items: center; gap: 7px; min-width: 96px; }
.score-bar {
  width: 52px;
  height: 7px;
  background: #e2e8f0;
  border-radius: 999px;
  overflow: hidden;
  flex-shrink: 0;
}
.score-fill { height: 100%; border-radius: 999px; }
.fill-high { background: #059669; }
.fill-med { background: #d97706; }
.fill-low { background: #64748b; }
details.cand-card {
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--surface-alt);
  margin-bottom: 10px;
  overflow: hidden;
}
details.cand-card > summary {
  cursor: pointer;
  padding: 11px 14px;
  font-weight: 600;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  list-style: none;
  background: var(--surface);
}
details.cand-card > summary::-webkit-details-marker { display: none; }
details.cand-card[open] > summary { border-bottom: 1px solid var(--border); }
.cand-body { padding: 14px; background: var(--surface-alt); }
.notice-list { margin: 0; padding-left: 18px; }
.notice-list li { margin: 3px 0; font-size: 13px; }
.plain-list {
  background: var(--navy);
  color: #e2e8f0;
  border-radius: 10px;
  padding: 14px 16px;
  font-size: 12px;
  overflow-x: auto;
  max-height: 360px;
  white-space: pre;
  margin: 0;
}
.empty { color: var(--subtle); font-style: italic; margin: 0; }
.kv-row { display: flex; flex-wrap: wrap; gap: 8px 18px; font-size: 13px; color: var(--muted); }
.kv-row strong { color: var(--ink); }
.footer {
  margin-top: 26px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
  color: var(--subtle);
  font-size: 12px;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px;
}
@media (max-width: 640px) {
  .wrap { padding: 14px 12px 36px; }
  .hero { padding: 20px; }
  .hero h1 { font-size: 21px; }
  .card { padding: 16px; }
}
@media print {
  body { background: #ffffff; }
  .wrap { max-width: none; padding: 0; }
  .hero { box-shadow: none; background: #0f172a !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .card, .kpi { box-shadow: none; break-inside: avoid; }
  details.cand-card { break-inside: avoid; }
}
""".strip()


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _safe_url(url: Any) -> str | None:
    if not url or not isinstance(url, str):
        return None
    raw = url.strip()
    try:
        parsed = urlparse(raw)
    except Exception:
        return None
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return raw
    return None


def _badge_cls(value: str) -> str:
    low = value.strip().lower()
    if low in {
        "confirmed_high",
        "potwierdzone_wysoko",
        "exists",
        "ok",
        "hit",
        "wysokie",
        "high_confidence",
        "deliverable",
        "dostarczalny",
    }:
        return "badge-ok"
    if low in {
        "high",
        "wysokie_ryzyko",
        "yes",
        "tak",
        "error",
        "auth_error",
        "undeliverable",
        "niedostarczalny",
        "critical",
        "krytyczne",
    }:
        return "badge-danger"
    if low in {
        "medium",
        "średnie",
        "likely",
        "prawdopodobne",
        "rate_limited",
        "warning",
        "low",
        "niskie",
        "skipped_quota",
    }:
        return "badge-warn"
    if low in {"not_found", "brak", "no_hits", "brak_trafień", "brak_sygnałów", "none", "disabled", "pominięto"}:
        return "badge-neutral"
    return "badge-info"


def _badge(text: str, cls: str | None = None) -> str:
    css = cls if cls is not None else _badge_cls(text)
    return f'<span class="badge {css}">{_esc(text)}</span>'


def _timestamp_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _wrap_document(title: str, body: str) -> str:
    lang = "pl" if is_pl() else "en"
    footer_left = tr(
        "Metadata only — no passwords, password hashes, cookies, or raw infostealer logs are stored or displayed.",
        "Wyłącznie metadane — raport nie zawiera haseł, hashy, plików cookie ani surowych logów infostealerów.",
    )
    footer_right = tr(
        "Generated by namesur · For authorized research & self-audits only.",
        "Wygenerowano przez namesur · Wyłącznie do legalnych audytów i badań w kontrolowanych warunkach.",
    )
    return (
        f'<!DOCTYPE html>\n<html lang="{lang}">\n<head>\n'
        f'<meta charset="utf-8">\n'
        f'<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'<meta name="color-scheme" content="light">\n'
        f"<title>{_esc(title)}</title>\n"
        f"<style>{_CSS}</style>\n"
        f"</head>\n<body>\n<main class=\"wrap\">\n"
        f"{body}\n"
        f'<footer class="footer"><span>{_esc(footer_left)}</span><span>{_esc(footer_right)}</span></footer>\n'
        f"</main>\n</body>\n</html>\n"
    )


def _render_kpi(label: str, value_html: str) -> str:
    return f'<div class="kpi"><div class="kpi-label">{_esc(label)}</div><div class="kpi-val">{value_html}</div></div>'


def _render_breach_timeline(breaches: list[dict[str, Any]]) -> str:
    if not breaches:
        return f'<p class="empty">{_esc(tr("No breach incidents recorded.", "Brak odnotowanych wycieków."))}</p>'
    items: list[str] = []
    for inc in breaches:
        date_s = str(inc.get("date") or "?")
        name = str(inc.get("title") or inc.get("name") or "Unknown")
        sources = [str(s) for s in (inc.get("sources") or []) if s]
        src_html = " ".join(_badge(s, "badge-info") for s in sources)
        meta_parts: list[str] = []
        if inc.get("industry"):
            meta_parts.append(str(inc["industry"]))
        if inc.get("domain"):
            meta_parts.append(str(inc["domain"]))
        if inc.get("records"):
            try:
                meta_parts.append(f"{int(inc['records']):,} {tr('records', 'rekordów')}".replace(",", " "))
            except (TypeError, ValueError):
                meta_parts.append(str(inc["records"]))
        if inc.get("password_risk"):
            meta_parts.append(f"{tr('password risk', 'ryzyko hasła')}: {inc['password_risk']}")
        meta_html = f'<div class="tl-meta">{_esc(" · ".join(meta_parts))}</div>' if meta_parts else ""
        classes = [str(c) for c in (inc.get("data_classes") or []) if c]
        chips_html = ""
        if classes:
            chips_html = '<div class="chip-list">' + "".join(
                f'<span class="chip">{_esc(c)}</span>' for c in classes[:18]
            ) + "</div>"
        items.append(
            f'<div class="tl-item">'
            f'<div class="tl-head">{_badge(date_s, "badge-warn")}<span class="tl-title">{_esc(name)}</span>{src_html}</div>'
            f"{meta_html}{chips_html}"
            f"</div>"
        )
    return '<div class="timeline">' + "".join(items) + "</div>"


def _render_infostealer_card(infostealer: dict[str, Any]) -> str:
    email_hit = bool(infostealer.get("email_hit"))
    if not email_hit:
        return ""
    details = infostealer.get("details") if isinstance(infostealer.get("details"), dict) else {}
    records = details.get("stealer_records") if isinstance(details, dict) else None
    cards: list[str] = []
    if isinstance(records, list) and records:
        for rec in records[:10]:
            if not isinstance(rec, dict):
                continue
            rows: list[tuple[str, str]] = [
                (tr("Date", "Data"), str(rec.get("date_compromised") or "?")),
                (tr("OS", "System"), str(rec.get("operating_system") or "?")),
                (tr("Host", "Komputer"), str(rec.get("computer_name") or "?")),
            ]
            if rec.get("os_username"):
                rows.append((tr("OS user", "Użytkownik OS"), str(rec["os_username"])))
            if rec.get("ip"):
                rows.append((tr("IP (masked)", "IP (maskowane)"), str(rec["ip"])))
            if rec.get("total_user_services") is not None:
                rows.append((tr("User services", "Serwisy użytkownika"), str(rec["total_user_services"])))
            if rec.get("total_corporate_services") is not None:
                rows.append((tr("Corp services", "Serwisy firmowe"), str(rec["total_corporate_services"])))
            if rec.get("malware_family") or rec.get("stealer_family"):
                rows.append((tr("Family", "Rodzina"), str(rec.get("malware_family") or rec.get("stealer_family"))))
            if rec.get("top_logins"):
                logins = ", ".join(str(x) for x in rec["top_logins"][:8])
                rows.append((tr("Top logins", "Przykładowe loginy"), logins))
            dt_html = "".join(f"<dt>{_esc(k)}</dt><dd class=\"mono\">{_esc(v)}</dd>" for k, v in rows)
            cards.append(f'<div class="stealer-box"><dl class="stealer-kv">{dt_html}</dl></div>')
    note = tr(
        "Infostealer exposure detected (metadata only — passwords are stripped and never stored).",
        "Wykryto ekspozycję na malware typu infostealer (wyłącznie metadane — hasła są odrzucane).",
    )
    inner = f'<div class="stealer-grid">{"".join(cards)}</div>' if cards else f'<p class="empty">{_esc(note)}</p>'
    return (
        f'<section class="card card-danger">'
        f'<h2 class="card-title">{_esc(tr("Infostealer Exposure Alert", "Alert ekspozycji na infostealer"))}'
        f'{_badge(tr("DETECTED", "WYKRYTO"), "badge-danger")}</h2>'
        f'<p style="margin:0 0 12px;color:#7f1d1d;font-size:13px;">{_esc(note)}</p>'
        f"{inner}</section>"
    )


def _render_service_groups(grouped: dict[str, list[dict[str, Any]]], fallback_list: list[dict[str, Any]]) -> str:
    if not grouped and not fallback_list:
        return f'<p class="empty">{_esc(tr("No registered services detected.", "Brak wykrytych rejestracji w serwisach."))}</p>'
    source_groups: dict[str, list[dict[str, Any]]] = grouped or {tr("Services", "Serwisy"): fallback_list}
    blocks: list[str] = []
    for cat, sites in sorted(source_groups.items(), key=lambda kv: (-len(kv[1]), kv[0].lower())):
        chips: list[str] = []
        for s in sites:
            name = str(s.get("site_name") or "").strip()
            if not name:
                continue
            safe = _safe_url(s.get("url"))
            if safe:
                chips.append(
                    f'<span class="chip"><a href="{_esc(safe)}" target="_blank" rel="noopener noreferrer">{_esc(name)}</a></span>'
                )
            else:
                chips.append(f'<span class="chip">{_esc(name)}</span>')
        if chips:
            blocks.append(
                f'<div class="cat-group">'
                f'<div class="cat-name">{_esc(cat)} ({len(chips)})</div>'
                f'<div class="chip-list">{"".join(chips)}</div>'
                f"</div>"
            )
    return "".join(blocks)


def render_single_email_html(report: Any) -> str:
    """Renderuje samowystarczalny raport HTML dla trybu v2 (`SingleEmailReport`)."""
    a = report.assessment or {}
    mx_hint = (report.domain_mx or {}).get("provider_hint") or (
        tr("no MX (dead domain)", "brak MX (martwa domena)")
        if (report.domain_mx or {}).get("dead_domain")
        else tr("not checked", "nie sprawdzono")
    )
    exist_val = translate_status_value(str(a.get("existence_status", "nie_sprawdzono")))
    risk_val = translate_status_value(str(a.get("exposure_risk", "nie_sprawdzono")))
    stealer_yes = bool((report.infostealer_summary or {}).get("email_hit"))
    regs = (report.registrations or {}).get("registered_sites") or []
    grouped = (report.registrations or {}).get("categories") or {}
    gh = (report.registrations or {}).get("ghunt") or {}
    gh_status = str(gh.get("status") or translate_status_value("pominięto"))
    id_sum = a.get("identity_summary") or {}
    hard_matches = id_sum.get("hard_matches") or []
    soft_clues = id_sum.get("soft_clues") or []

    hero = (
        f'<header class="hero">'
        f'<div class="hero-top">'
        f'<span class="brand-pill">namesur · {_esc(tr("v2 Single Email Dossier", "v2 Raport adresu e-mail"))}</span>'
        f'<span class="hero-meta">{_esc(_timestamp_utc())}</span>'
        f"</div>"
        f'<h1 class="mono">{_esc(report.email)}</h1>'
        f'<div class="hero-sub">'
        f'<span>{_esc(tr("Canonical", "Kanon"))}: <strong class="mono">{_esc(report.canonical_email)}</strong></span>'
        f'<span>{_esc(tr("Provider", "Dostawca"))}: <strong>{_esc(report.provider_family or "-")}</strong></span>'
        f'<span>MX: <strong>{_esc(mx_hint)}</strong></span>'
        + (
            f'<span>{_esc(tr("Derived username", "Nick z adresu"))}: <strong class="mono">{_esc(report.derived_username)}</strong></span>'
            if report.derived_username
            else ""
        )
        + "</div></header>"
    )

    kpis = '<section class="kpi-grid">' + "".join(
        [
            _render_kpi(tr("Mailbox existence", "Istnienie skrzynki"), _badge(exist_val)),
            _render_kpi(tr("Exposure risk", "Ryzyko ekspozycji"), _badge(risk_val)),
            _render_kpi(tr("Breach incidents", "Incydenty wycieków"), _esc(len(report.breach_timeline))),
            _render_kpi(
                "Infostealer",
                _badge(tr("YES", "TAK"), "badge-danger") if stealer_yes else _badge(tr("None", "Brak"), "badge-ok"),
            ),
            _render_kpi(tr("Registrations", "Rejestracje"), _esc(len(regs))),
            _render_kpi(tr("Discovered pivots", "Nowe pivoty"), _esc(len(report.discovered_pivots))),
        ]
    ) + "</section>"

    # 1. Istnienie skrzynki
    reasons = a.get("existence_reasons") or []
    exist_body = (
        '<ul class="reason-list">' + "".join(f"<li>{_esc(translate_reason_text(str(r)))}</li>" for r in reasons) + "</ul>"
        if reasons
        else f'<p class="empty">{_esc(tr("No mailbox existence signals recorded.", "Brak sygnałów istnienia skrzynki."))}</p>'
    )
    exist_card = (
        f'<section class="card">'
        f'<h2 class="card-title">{_esc(tr("1. Mailbox Existence", "1. Istnienie skrzynki"))} {_badge(exist_val)}</h2>'
        f"{exist_body}</section>"
    )

    # 2. Infostealer (jeśli trafienie)
    stealer_card = _render_infostealer_card(report.infostealer_summary or {})

    # 3. Oś czasu wycieków
    date_span = f'<span class="badge badge-neutral">{_esc(a["date_span"])}</span>' if a.get("date_span") else ""
    pastes_note = ""
    if a.get("pastes_count"):
        pastes_note = f' · pastes: <strong>{_esc(a["pastes_count"])}</strong>'
    breach_card = (
        f'<section class="card">'
        f'<h2 class="card-title">{_esc(tr("2. Breach Timeline", "2. Oś czasu wycieków"))} {date_span}</h2>'
        f'<p class="kv-row" style="margin:0 0 14px;">'
        f'<span>{_esc(tr("Risk", "Ryzyko"))}: {_badge(risk_val)}</span>'
        f'<span>{_esc(tr("Incidents", "Incydenty"))}: <strong>{_esc(len(report.breach_timeline))}</strong>{pastes_note}</span>'
        f"</p>"
        f"{_render_breach_timeline(report.breach_timeline)}"
        f"</section>"
    )

    # 4. Rejestracje (user-scanner + GHunt)
    gh_extra = ""
    if gh.get("gaia_id"):
        gh_extra = f' · GAIA ID: <span class="mono">{_esc(gh["gaia_id"])}</span>'
    reg_card = (
        f'<section class="card">'
        f'<h2 class="card-title">{_esc(tr("3. Registered Services & Google Account", "3. Zarejestrowane serwisy i konto Google"))}'
        f'{_badge(f"{len(regs)} {tr("services", "serwisów")}", "badge-info")}</h2>'
        f'<p class="kv-row" style="margin:0 0 14px;">'
        f'<span>GHunt: {_badge(gh_status)}{gh_extra}</span>'
        f"</p>"
        f"{_render_service_groups(grouped, regs)}"
        f"</section>"
    )

    # 5. Tożsamość i pivoty
    id_parts: list[str] = []
    if hard_matches:
        id_parts.append(
            f'<div class="cat-group"><div class="cat-name">{_esc(tr("Hard matches", "Twarde dopasowania"))} ({len(hard_matches)})</div>'
            '<ul class="reason-list">' + "".join(f"<li>{_esc(m)}</li>" for m in hard_matches) + "</ul></div>"
        )
    if soft_clues:
        id_parts.append(
            f'<div class="cat-group"><div class="cat-name">{_esc(tr("Username clues", "Poszlaki po nicku"))} ({len(soft_clues)})</div>'
            '<ul class="reason-list">' + "".join(f"<li>{_esc(c)}</li>" for c in soft_clues) + "</ul></div>"
        )
    if not id_parts:
        id_parts.append(f'<p class="empty">{_esc(tr("No identity profile matches recorded.", "Brak dopasowań profili tożsamości."))}</p>')

    pivots_html = ""
    if report.discovered_pivots:
        rows = "".join(
            f'<tr><td>{_badge(str(p.get("type") or "-"), "badge-info")}</td>'
            f'<td class="mono">{_esc(p.get("value") or "")}</td>'
            f'<td>{_esc(p.get("source") or "")}</td></tr>'
            for p in report.discovered_pivots
        )
        pivots_html = (
            f'<div class="cat-group" style="margin-top:14px;">'
            f'<div class="cat-name">{_esc(tr("Discovered Pivots", "Odkryte pivoty"))} ({len(report.discovered_pivots)})</div>'
            f'<div class="table-wrap"><table><thead><tr>'
            f'<th>{_esc(tr("Type", "Typ"))}</th><th>{_esc(tr("Value", "Wartość"))}</th><th>{_esc(tr("Source", "Źródło"))}</th>'
            f"</tr></thead><tbody>{rows}</tbody></table></div></div>"
        )
    id_card = (
        f'<section class="card">'
        f'<h2 class="card-title">{_esc(tr("4. Identity Signals & Pivots", "4. Sygnały tożsamości i pivoty"))}</h2>'
        f"{''.join(id_parts)}{pivots_html}</section>"
    )

    # 6. Statusy dostawców + ostrzeżenia + kredyty
    prov_chips = "".join(
        f'<span class="chip"><strong class="mono">{_esc(k)}</strong>: {_badge(translate_status_value(str(v)))}</span>'
        for k, v in sorted((report.provider_statuses or {}).items())
    )
    prov_card = ""
    if prov_chips:
        prov_card = (
            f'<section class="card">'
            f'<h2 class="card-title">{_esc(tr("Provider Statuses", "Statusy źródeł"))}</h2>'
            f'<div class="chip-list">{prov_chips}</div></section>'
        )

    warn_card = ""
    warn_items: list[str] = [translate_reason_text(str(w)) for w in (report.warnings or [])]
    if report.one_time_credits_used:
        ot = ", ".join(f"{k}={int(v)}" for k, v in sorted(report.one_time_credits_used.items()))
        warn_items.insert(0, f"{tr('ONE-TIME starter credits used', 'Zużyto kredyty JEDNORAZOWE')}: {ot}")
    if warn_items:
        warn_card = (
            f'<section class="card card-warn">'
            f'<h2 class="card-title">{_esc(tr("Notes & Warnings", "Uwagi i ostrzeżenia"))}</h2>'
            '<ul class="notice-list">' + "".join(f"<li>{_esc(w)}</li>" for w in warn_items) + "</ul></section>"
        )

    return _wrap_document(
        f"namesur · {report.email}",
        hero + kpis + exist_card + stealer_card + breach_card + reg_card + id_card + prov_card + warn_card,
    )


def _score_bar(score: int) -> str:
    clamped = max(0, min(100, int(score)))
    fill_cls = "fill-high" if clamped >= 60 else ("fill-med" if clamped >= 35 else "fill-low")
    return (
        f'<span class="score-wrap">'
        f'<span class="score-bar"><span class="score-fill {fill_cls}" style="width:{clamped}%"></span></span>'
        f'<strong class="mono">{clamped}</strong></span>'
    )


def _breach_dict_from_obj(b: Any) -> dict[str, Any]:
    if isinstance(b, dict):
        return b
    return {
        "key": getattr(b, "key", ""),
        "name": getattr(b, "name", ""),
        "title": getattr(b, "title", ""),
        "date": getattr(b, "date", ""),
        "domain": getattr(b, "domain", ""),
        "industry": getattr(b, "industry", ""),
        "data_classes": list(getattr(b, "data_classes", []) or []),
        "records": getattr(b, "records", None),
        "password_risk": getattr(b, "password_risk", ""),
        "sources": list(getattr(b, "sources", []) or []),
    }


def render_leaks_html(report: Any, *, title: str = "") -> str:
    """Renderuje samowystarczalny raport HTML dla trybu v1 (`LeaksReport`)."""
    meta = report.metadata or {}
    assessments = list(report.assessments or [])
    header_title = title.strip() or tr("Candidate Ranking Report", "Raport typowania kandydatów e-mail")
    enabled_sources = [str(s) for s in (meta.get("enabled_providers") or []) if s]
    top_score = max((int(a.score) for a in assessments), default=0)
    hits_count = sum(1 for a in assessments if a.breaches or (a.infostealer or {}).get("email_hit") or (a.ghunt_summary or {}).get("status") == "EXISTS")

    hero = (
        f'<header class="hero">'
        f'<div class="hero-top">'
        f'<span class="brand-pill">namesur · {_esc(tr("v1 Candidate Ranking", "v1 Ranking kandydatów"))}</span>'
        f'<span class="hero-meta">{_esc(_timestamp_utc())}</span>'
        f"</div>"
        f"<h1>{_esc(header_title)}</h1>"
        f'<div class="hero-sub">'
        f'<span>{_esc(tr("Sources", "Źródła"))}: <strong>{_esc(", ".join(enabled_sources) or "-")}</strong></span>'
        f'<span>LeakCheck SHA-256[:24]: <strong>{_esc(tr("yes", "tak") if meta.get("leakcheck_hashed") else tr("no", "nie"))}</strong></span>'
        + (
            f'<span>{_esc(tr("Profile", "Profil"))}: <strong>{_esc(meta["scan_profile"])}</strong></span>'
            if meta.get("scan_profile")
            else ""
        )
        + "</div></header>"
    )

    kpis = '<section class="kpi-grid">' + "".join(
        [
            _render_kpi(tr("Candidates input", "Kandydaci (wejście)"), _esc(meta.get("candidates_input", len(assessments)))),
            _render_kpi(tr("Unique checked", "Unikalni"), _esc(meta.get("candidates_unique", len(assessments)))),
            _render_kpi(tr("Deduplicated", "Odduplikowane"), _esc(meta.get("duplicates_removed_before_network", 0))),
            _render_kpi(tr("With signals", "Z sygnałami"), _esc(hits_count)),
            _render_kpi(tr("Top score", "Najwyższy wynik"), f"{top_score}/100"),
        ]
    ) + "</section>"

    # Ostrzeżenia + budżet
    warn_items: list[str] = [str(w) for w in (report.warnings or [])]
    budget = meta.get("xposedornot_budget")
    if isinstance(budget, dict):
        warn_items.insert(
            0,
            f"XposedOrNot: {tr('hour', 'godzina')} {budget.get('used_last_hour')}/{budget.get('hourly_limit')} · "
            f"{tr('day', 'dzień')} {budget.get('used_last_day')}/{budget.get('daily_limit')}",
        )
    warn_card = ""
    if warn_items:
        warn_card = (
            f'<section class="card card-warn">'
            f'<h2 class="card-title">{_esc(tr("Budget & Warnings", "Budżet i ostrzeżenia"))}</h2>'
            '<ul class="notice-list">' + "".join(f"<li>{_esc(w)}</li>" for w in warn_items) + "</ul></section>"
        )

    # Tabela rankingu
    rows_html: list[str] = []
    for idx, item in enumerate(assessments, 1):
        conf_lbl = translate_status_value(str(item.confidence))
        years = sorted({str(b.date)[:4] for b in (item.breaches or []) if getattr(b, "date", "")})
        span = f" ({years[0]}–{years[-1]})" if len(years) >= 2 else (f" ({years[0]})" if years else "")
        stealer = bool((item.infostealer or {}).get("email_hit"))
        gh_st = str((item.ghunt_summary or {}).get("status") or "")
        us = item.user_scanner or {}
        us_txt = f"{us.get('registered_count', 0)}" if us.get("status") == "ok" else "—"
        ident = item.identity or {}
        id_delta = ident.get("score_delta")
        id_txt = f"{id_delta:+d}" if isinstance(id_delta, int) and id_delta else "—"
        pat_txt = item.pattern
        if item.source_username:
            pat_txt += f" ({item.source_username})"
        flags_html = " ".join(_badge(f, "badge-neutral") for f in (item.flags or [])[:3])
        rows_html.append(
            f"<tr>"
            f'<td class="mono">{idx}</td>'
            f'<td class="mono"><strong>{_esc(item.email)}</strong></td>'
            f"<td>{_score_bar(item.score)}</td>"
            f"<td>{_badge(conf_lbl)}</td>"
            f"<td>{_esc(pat_txt)}</td>"
            f"<td>{_esc(len(item.breaches or []))}{_esc(span)}</td>"
            f'<td>{_badge(tr("YES", "TAK"), "badge-danger") if stealer else "—"}</td>'
            f"<td>{_badge(gh_st) if gh_st else '—'}</td>"
            f'<td class="mono">{_esc(us_txt)}</td>'
            f'<td class="mono">{_esc(id_txt)}</td>'
            f"<td>{flags_html or '—'}</td>"
            f"</tr>"
        )
    table_card = (
        f'<section class="card">'
        f'<h2 class="card-title">{_esc(tr("Heuristic Candidate Ranking", "Heurystyczny ranking kandydatów"))}'
        f'{_badge(str(len(assessments)), "badge-info")}</h2>'
        + (
            '<div class="table-wrap"><table><thead><tr>'
            f'<th>#</th><th>{_esc(tr("Email", "Adres e-mail"))}</th><th>{_esc(tr("Score", "Wynik"))}</th>'
            f'<th>{_esc(tr("Confidence", "Pewność"))}</th><th>{_esc(tr("Pattern", "Wzorzec"))}</th>'
            f'<th>{_esc(tr("Breaches", "Wycieki"))}</th><th>Stealer</th><th>GHunt</th>'
            f"<th>user-scanner</th><th>Identity</th><th>{_esc(tr('Flags', 'Flagi'))}</th>"
            f"</tr></thead><tbody>{''.join(rows_html)}</tbody></table></div>"
            if rows_html
            else f'<p class="empty">{_esc(tr("No candidates in report.", "Brak kandydatów w raporcie."))}</p>'
        )
        + "</section>"
    )

    # Szczegółowe karty <details> dla czołówki (max 25)
    detail_cards: list[str] = []
    for idx, item in enumerate(assessments[:25], 1):
        conf_lbl = translate_status_value(str(item.confidence))
        summary = (
            f'<summary>'
            f'<span><span class="mono">#{idx}</span> <strong class="mono">{_esc(item.email)}</strong></span>'
            f'<span>{_score_bar(item.score)} {_badge(conf_lbl)}</span>'
            f"</summary>"
        )
        parts: list[str] = []
        if item.reasons:
            parts.append(
                f'<div class="cat-group"><div class="cat-name">{_esc(tr("Reasons", "Uzasadnienie"))}</div>'
                '<ul class="reason-list">' + "".join(f"<li>{_esc(r)}</li>" for r in item.reasons) + "</ul></div>"
            )
        if item.breaches:
            bdicts = [_breach_dict_from_obj(b) for b in item.breaches]
            parts.append(
                f'<div class="cat-group"><div class="cat-name">{_esc(tr("Breach timeline", "Oś czasu wycieków"))}</div>'
                f"{_render_breach_timeline(bdicts)}</div>"
            )
        stealer_block = _render_infostealer_card(item.infostealer or {})
        if stealer_block:
            parts.append(stealer_block)
        us = item.user_scanner or {}
        if us.get("status") == "ok" and us.get("registered_sites"):
            parts.append(
                f'<div class="cat-group"><div class="cat-name">user-scanner ({len(us["registered_sites"])})</div>'
                f"{_render_service_groups({}, us['registered_sites'])}</div>"
            )
        open_attr = " open" if idx <= 3 and (item.breaches or (item.infostealer or {}).get("email_hit")) else ""
        detail_cards.append(f'<details class="cand-card"{open_attr}>{summary}<div class="cand-body">{"".join(parts) or "<p class=empty>—</p>"}</div></details>')

    details_section = ""
    if detail_cards:
        details_section = (
            f'<section class="card">'
            f'<h2 class="card-title">{_esc(tr("Top Candidate Dossiers", "Szczegóły najlepszych kandydatów"))}</h2>'
            f"{''.join(detail_cards)}</section>"
        )

    # Maigret (jeśli obecny)
    maigret_card = ""
    if isinstance(report.maigret, dict) and report.maigret:
        m_hits = report.maigret.get("profiles") or report.maigret.get("found") or []
        m_count = report.maigret.get("total_found") or len(m_hits)
        chips: list[str] = []
        if isinstance(m_hits, list):
            for p in m_hits[:60]:
                if isinstance(p, dict):
                    label = str(p.get("site") or p.get("site_name") or p.get("username") or "profile")
                    safe = _safe_url(p.get("url"))
                    if safe:
                        chips.append(
                            f'<span class="chip"><a href="{_esc(safe)}" target="_blank" rel="noopener noreferrer">{_esc(label)}</a></span>'
                        )
                    else:
                        chips.append(f'<span class="chip">{_esc(label)}</span>')
        maigret_card = (
            f'<section class="card">'
            f'<h2 class="card-title">Maigret {_badge(str(m_count), "badge-info")}</h2>'
            + (f'<div class="chip-list">{"".join(chips)}</div>' if chips else f'<p class="empty">{_esc(tr("Status", "Status"))}: {_esc(report.maigret.get("status", "ok"))}</p>')
            + "</section>"
        )

    return _wrap_document(
        f"namesur · {header_title}",
        hero + kpis + warn_card + table_card + details_section + maigret_card,
    )


def render_generation_html(result: Any, depth: Any = None) -> str:
    """Renderuje samowystarczalny raport HTML dla czystego generatora v1 (offline)."""
    emails = list(result.emails or [])
    depth_val = depth.value if hasattr(depth, "value") else (str(depth) if depth else "-")
    hero = (
        f'<header class="hero">'
        f'<div class="hero-top">'
        f'<span class="brand-pill">namesur · {_esc(tr("v1 Offline Permutation Report", "v1 Raport permutacji (offline)"))}</span>'
        f'<span class="hero-meta">{_esc(_timestamp_utc())}</span>'
        f"</div>"
        f'<h1>{_esc(tr("Generated Email Permutations", "Wygenerowane permutacje adresów e-mail"))}</h1>'
        f'<div class="hero-sub"><span>{_esc(tr("Depth", "Głębokość"))}: <strong>{_esc(depth_val)}</strong></span></div>'
        f"</header>"
    )
    kpis = '<section class="kpi-grid">' + "".join(
        [
            _render_kpi(tr("Returned", "Zwrócono"), _esc(len(emails))),
            _render_kpi(tr("Total raw", "Wszystkich surowych"), _esc(result.total_raw)),
            _render_kpi(tr("Valid unique", "Poprawnych unikalnych"), _esc(result.total_valid_unique)),
            _render_kpi(
                tr("Truncated", "Obcięto limitem"),
                _badge(tr("Yes", "Tak"), "badge-warn") if result.truncated else _badge(tr("No", "Nie"), "badge-ok"),
            ),
        ]
    ) + "</section>"

    rows = "".join(
        f'<tr><td class="mono">{idx}</td><td class="mono"><strong>{_esc(e.email)}</strong></td>'
        f'<td class="mono">{_esc(e.local_part)}</td><td class="mono">{_esc(e.domain)}</td>'
        f"<td>{_esc(e.pattern)}</td><td class=\"mono\">{_esc(e.score)}</td>"
        f"<td>{_badge(e.pattern_type, 'badge-info' if e.pattern_type == 'username_direct' else 'badge-neutral')}</td></tr>"
        for idx, e in enumerate(emails[:2000], 1)
    )
    plain = "\n".join(e.email for e in emails)
    trunc_note = (
        f'<p class="empty" style="margin-top:10px;">{_esc(tr("Table shows first 2,000 rows; full list is in the plain-text block below.", "Tabela pokazuje pierwsze 2000 wierszy; pełna lista znajduje się poniżej."))}</p>'
        if len(emails) > 2000
        else ""
    )
    table_card = (
        f'<section class="card">'
        f'<h2 class="card-title">{_esc(tr("Candidates Table", "Tabela kandydatów"))} {_badge(str(len(emails)), "badge-info")}</h2>'
        + (
            '<div class="table-wrap"><table><thead><tr>'
            f'<th>#</th><th>{_esc(tr("Email", "Adres e-mail"))}</th><th>{_esc(tr("Local", "Część lokalna"))}</th>'
            f'<th>{_esc(tr("Domain", "Domena"))}</th><th>{_esc(tr("Pattern", "Wzorzec"))}</th>'
            f'<th>{_esc(tr("Score", "Priorytet"))}</th><th>{_esc(tr("Type", "Typ"))}</th>'
            f"</tr></thead><tbody>{rows}</tbody></table></div>{trunc_note}"
            if rows
            else f'<p class="empty">{_esc(tr("No valid email permutations generated.", "Nie wygenerowano żadnych poprawnych adresów."))}</p>'
        )
        + "</section>"
    )
    plain_card = (
        f'<section class="card">'
        f'<details class="cand-card"><summary>{_esc(tr("Plain-text list (copy/paste)", "Lista tekstowa (kopiuj/wklej)"))}</summary>'
        f'<div class="cand-body"><pre class="plain-list mono">{_esc(plain)}</pre></div></details></section>'
    )
    return _wrap_document("namesur · Permutations", hero + kpis + table_card + plain_card)


def render_ghunt_html(scan_result: Any) -> str:
    """Renderuje samowystarczalny raport HTML dla wyników GHUNT-Masscan."""
    stats = (scan_result.scan_info or {}).get("stats") or {}
    results = list(scan_result.results or [])
    hero = (
        f'<header class="hero">'
        f'<div class="hero-top">'
        f'<span class="brand-pill">namesur · GHUNT-Masscan</span>'
        f'<span class="hero-meta">{_esc(_timestamp_utc())}</span>'
        f"</div>"
        f'<h1>{_esc(tr("GHunt Verification Report", "Raport weryfikacji GHunt"))}</h1>'
        f"</header>"
    )
    kpis = '<section class="kpi-grid">' + "".join(
        [
            _render_kpi(tr("Checked", "Sprawdzono"), _esc(scan_result.selected_count)),
            _render_kpi(tr("Skipped", "Pominięto"), _esc(scan_result.skipped_count)),
            _render_kpi(tr("Existing", "Istniejące"), _badge(str(stats.get("existing", 0)), "badge-ok")),
            _render_kpi(tr("Not found", "Brak"), _esc(stats.get("not_found", 0))),
            _render_kpi(tr("Errors", "Błędy"), _esc(stats.get("errors", 0))),
        ]
    ) + "</section>"
    rows = "".join(
        f'<tr><td class="mono"><strong>{_esc(r.get("email", ""))}</strong></td>'
        f"<td>{_badge(str(r.get('status', '')))}</td>"
        f'<td class="mono">{_esc(r.get("gaia_id", "") or "—")}</td>'
        f'<td>{_esc(r.get("last_updated", "") or "—")}</td></tr>'
        for r in results
    )
    table_card = (
        f'<section class="card">'
        f'<h2 class="card-title">{_esc(tr("Checked Addresses", "Sprawdzone adresy"))}</h2>'
        + (
            '<div class="table-wrap"><table><thead><tr>'
            f'<th>{_esc(tr("Email", "Adres e-mail"))}</th><th>Status</th><th>GAIA ID</th><th>{_esc(tr("Updated", "Aktualizacja"))}</th>'
            f"</tr></thead><tbody>{rows}</tbody></table></div>"
            if rows
            else f'<p class="empty">{_esc(tr("No results returned.", "Brak zwróconych wyników."))}</p>'
        )
        + "</section>"
    )
    return _wrap_document("namesur · GHunt Report", hero + kpis + table_card)


def _slugify(value: str, fallback: str = "report") -> str:
    low = (value or "").strip().lower().replace("@", "_at_")
    cleaned = _SLUG_RE.sub("_", low).strip("._-")
    return (cleaned[:48] or fallback)


def save_html_report(
    html_content: str,
    *,
    mode: str,
    subject: str,
    html_dir: str | Path = DEFAULT_REPORTS_DIR,
) -> Path:
    """Zapisuje samowystarczalny raport HTML do katalogu (domyślnie `reports/`)."""
    target_dir = Path(html_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    slug = _slugify(subject, fallback=mode)
    base_name = f"{mode}_{slug}_{ts}"
    out_path = target_dir / f"{base_name}.html"
    counter = 2
    while out_path.exists():
        out_path = target_dir / f"{base_name}_{counter}.html"
        counter += 1
    out_path.write_text(html_content, encoding="utf-8")
    return out_path
