"""Formatery dla trybu v2 (`--email`): JSON, CSV, TXT oraz podsumowanie terminala."""

from __future__ import annotations

import csv
import io
import json

from namesur.i18n import tr, translate_reason_text, translate_status_value
from namesur.models import OutputFormat
from namesur.single_email.models import SingleEmailReport


def format_single_email_json(report: SingleEmailReport) -> str:
    """Zapisuje pełny ustrukturyzowany raport v2 (wyłącznie metadane, zero haseł)."""
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n"


def format_single_email_txt(report: SingleEmailReport) -> str:
    """Czytelny tekstowy raport ekspozycji i śladów jednego adresu e-mail (EN domyślnie, `--pl` PL)."""
    a = report.assessment
    mx_hint = report.domain_mx.get("provider_hint") or (
        tr("no MX", "brak MX") if report.domain_mx.get("dead_domain") else tr("not checked", "nie sprawdzono")
    )
    lines = [
        f"Email: {report.email} ({tr('canonical', 'kanoniczny')}: {report.canonical_email})",
        f"{tr('Provider', 'Dostawca')}: {report.provider_family} | {tr('Public domain', 'Domena publiczna')}: {tr('yes', 'tak') if report.is_public_domain else tr('no', 'nie')}",
        f"MX: {mx_hint}",
        f"{tr('Mailbox existence', 'Istnienie skrzynki')}: {translate_status_value(str(a.get('existence_status', 'nie_sprawdzono')))}",
        f"{tr('Exposure risk', 'Ryzyko ekspozycji')}: {translate_status_value(str(a.get('exposure_risk', 'nie_sprawdzono')))} ({tr('incidents', 'incydenty')}: {len(report.breach_timeline)})",
    ]
    if report.breach_timeline:
        lines.append(tr("\nBreach timeline (metadata only, no passwords):", "\nOś czasu wycieków (metadane, bez haseł):"))
        for inc in report.breach_timeline:
            srcs = ",".join(inc.get("sources") or [])
            lines.append(f"  - [{inc.get('date') or '?'}] {inc.get('title') or inc.get('name')} ({srcs})")
    regs = report.registrations.get("registered_sites") or []
    if regs:
        lines.append(f"\n{tr('Registered services', 'Zarejestrowane serwisy')} ({len(regs)}):")
        for s in regs[:40]:
            lines.append(f"  - [{s.get('category') or '-'}] {s.get('site_name')} {s.get('url') or ''}".rstrip())
    if report.discovered_pivots:
        lines.append(f"\n{tr('Discovered pivots', 'Nowe tropy')} ({len(report.discovered_pivots)}):")
        for p in report.discovered_pivots[:25]:
            lines.append(f"  - ({p.get('type')}) {p.get('value')} [{p.get('source')}]")
    return "\n".join(lines) + "\n"


def format_single_email_csv(report: SingleEmailReport) -> str:
    """Spłaszczony eksport CSV (jeden wiersz podsumowania + zdarzenia)."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(
        [
            "section",
            "email",
            "provider_family",
            "existence_status",
            "exposure_risk",
            "date",
            "name",
            "category_or_type",
            "sources_or_url",
            "details",
        ]
    )
    a = report.assessment
    w.writerow(
        [
            "summary",
            report.email,
            report.provider_family,
            a.get("existence_status", ""),
            a.get("exposure_risk", ""),
            a.get("date_span", ""),
            f"breaches={len(report.breach_timeline)}",
            f"registrations={len(report.registrations.get('registered_sites') or [])}",
            f"pivots={len(report.discovered_pivots)}",
            " | ".join(a.get("existence_reasons") or []),
        ]
    )
    for inc in report.breach_timeline:
        w.writerow(
            [
                "breach",
                report.email,
                report.provider_family,
                "",
                "",
                inc.get("date", ""),
                inc.get("title") or inc.get("name", ""),
                ",".join(inc.get("data_classes") or []),
                ",".join(inc.get("sources") or []),
                inc.get("industry", ""),
            ]
        )
    for site in report.registrations.get("registered_sites") or []:
        w.writerow(
            [
                "registration",
                report.email,
                report.provider_family,
                "",
                "",
                "",
                site.get("site_name", ""),
                site.get("category", ""),
                site.get("url", ""),
                "Registered",
            ]
        )
    for pv in report.discovered_pivots:
        w.writerow(
            [
                "pivot",
                report.email,
                report.provider_family,
                "",
                "",
                "",
                pv.get("value", ""),
                pv.get("type", ""),
                pv.get("source", ""),
                "",
            ]
        )
    return buf.getvalue()


def format_single_email_result(report: SingleEmailReport, output_format: OutputFormat) -> str:
    """Wybiera odpowiedni formater dla raportu v2."""
    if output_format == OutputFormat.JSON:
        return format_single_email_json(report)
    if output_format == OutputFormat.CSV:
        return format_single_email_csv(report)
    if output_format == OutputFormat.TXT:
        return format_single_email_txt(report)
    if output_format == OutputFormat.HTML:
        from namesur.html_report import render_single_email_html

        return render_single_email_html(report)
    raise ValueError(f"Nieobsługiwany format wyjściowy: {output_format}")


def format_single_email_summary(report: SingleEmailReport) -> str:
    """Kolorowe, ramkowane podsumowanie dossier v2 na stderr (JSON/CSV/TXT zostają czyste!)."""
    from namesur import term

    a = report.assessment
    mx_hint = report.domain_mx.get("provider_hint") or (
        tr("no MX (dead domain)", "brak MX (martwa_domena)") if report.domain_mx.get("dead_domain") else tr("not checked", "nie sprawdzono")
    )
    exist_val = translate_status_value(str(a.get("existence_status", "nie_sprawdzono")))
    risk_val = translate_status_value(str(a.get("exposure_risk", "nie_sprawdzono")))
    stealer_yes = bool(report.infostealer_summary.get("email_hit"))
    stealer_val = tr("YES", "TAK") if stealer_yes else tr("none/not checked", "brak/nie sprawdzono")
    regs = report.registrations.get("registered_sites") or []
    gh_status = str(report.registrations.get("ghunt", {}).get("status", translate_status_value("pominięto")))
    id_sum = a.get("identity_summary") or {}

    lbl_w = 24
    def _row(label: str, value: str) -> str:
        return f"{term.style(f'{label:<{lbl_w}}', term.DIM)}{value}"

    body_lines: list[str] = [
        _row(tr("Email", "Adres e-mail"), term.style(report.email, term.BOLD, term.WHITE)),
        _row(tr("Canonical", "Kanon"), report.canonical_email),
        _row(tr("Provider / MX", "Dostawca / MX"), f"{report.provider_family}  ·  {mx_hint}"),
        "",
        _row(f"1. {tr('Mailbox existence', 'Istnienie skrzynki')}", term.color_badge(exist_val)),
    ]
    for r in (a.get("existence_reasons") or [])[:5]:
        body_lines.append(f"   {term.style('•', term.GREEN)} {translate_reason_text(str(r))}")

    body_lines.append("")
    body_lines.append(
        _row(
            f"2. {tr('Breaches / stealers', 'Wycieki / stealery')}",
            f"{tr('risk', 'ryzyko')}={term.color_badge(risk_val)}  ·  "
            f"{tr('incidents', 'incydenty')}={term.style(str(len(report.breach_timeline)), term.BOLD)}  ·  "
            f"pastes={a.get('pastes_count', 0)}  ·  "
            f"infostealer={term.color_badge(stealer_val)}",
        )
    )
    if stealer_yes:
        hr_details = report.infostealer_summary.get("details") or {}
        if isinstance(hr_details, dict):
            for srec in (hr_details.get("stealer_records") or [])[:5]:
                parts = [
                    f"{tr('date', 'data')}={srec.get('date_compromised') or '?'}",
                    f"OS={srec.get('operating_system') or '?'}",
                    f"host={srec.get('computer_name') or '?'}",
                ]
                if srec.get("os_username"):
                    parts.append(f"user_OS={srec['os_username']}")
                if srec.get("ip"):
                    parts.append(f"IP={srec['ip']}")
                if srec.get("total_user_services") is not None:
                    parts.append(f"user_services={srec['total_user_services']}")
                if srec.get("top_logins"):
                    parts.append(f"{tr('logins', 'loginy')}={','.join(str(x) for x in srec['top_logins'][:5])}")
                body_lines.append(f"   {term.style('⚠ [infostealer]', term.BOLD, term.RED)} " + " | ".join(parts))

    if report.breach_timeline:
        if a.get("date_span"):
            body_lines.append(f"   {term.style(tr('Date range', 'Zakres dat') + ':', term.DIM)} {a.get('date_span')}")
        for inc in report.breach_timeline[:8]:
            body_lines.append(
                f"   {term.style('•', term.YELLOW)} [{inc.get('date') or '?'}] "
                f"{inc.get('title') or inc.get('name')} "
                f"{term.style('(' + ','.join(inc.get('sources') or []) + ')', term.DIM)}"
            )

    body_lines.append("")
    body_lines.append(
        _row(
            f"3. {tr('Registrations', 'Rejestracje')}",
            f"user-scanner={term.style(str(len(regs)), term.BOLD)} {tr('services', 'serwisów')}  ·  GHunt={term.color_badge(gh_status)}",
        )
    )
    if regs:
        grouped = report.registrations.get("categories") or {}
        if grouped:
            for cat, sites in grouped.items():
                names = ", ".join(str(s.get("site_name") or "") for s in sites if s.get("site_name"))
                if names:
                    body_lines.append(f"   {term.style(f'[{cat}]', term.BOLD, term.CYAN)} {names}")
        else:
            body_lines.append("   • " + ", ".join(str(s.get("site_name") or "") for s in regs if s.get("site_name")))

    body_lines.append("")
    body_lines.append(
        _row(
            f"4. {tr('Identity & pivots', 'Tożsamość i pivoty')}",
            f"{tr('hard matches', 'twarde dopasowania')}={len(id_sum.get('hard_matches') or [])}  ·  "
            f"{tr('username clues', 'poszlaki po nicku')}={len(id_sum.get('soft_clues') or [])}  ·  "
            f"{tr('pivots', 'pivoty')}={len(report.discovered_pivots)}",
        )
    )
    if report.discovered_pivots:
        sample = ", ".join(f"({p.get('type')}) {p.get('value')}" for p in report.discovered_pivots[:6])
        body_lines.append(f"   {term.style('→', term.MAGENTA)} {sample}")

    if report.one_time_credits_used:
        ot = ", ".join(f"{k}={int(v)}" for k, v in sorted(report.one_time_credits_used.items()))
        body_lines.append("")
        body_lines.append(
            term.style(f"⚠ {tr('ONE-TIME starter credits used', 'Zużyto kredyty JEDNORAZOWE')}: {ot}", term.BOLD, term.YELLOW)
        )

    for w in report.warnings[:8]:
        body_lines.append(term.style(f"  ! {tr('Note', 'Uwaga')}: {translate_reason_text(str(w))}", term.YELLOW))

    return term.box(
        tr("Email Dossier (v2)", "Raport adresu e-mail (v2)"),
        body_lines,
        border_code=term.CYAN,
        title_code=term.BOLD + term.CYAN,
    )
