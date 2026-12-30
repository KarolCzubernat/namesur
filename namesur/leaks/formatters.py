"""Formatery wyników potoku wycieków: TXT, CSV, JSON oraz podsumowanie w terminalu."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict

from namesur.leaks.models import CandidateAssessment, LeaksReport
from namesur.leaks.scoring import extract_years
from namesur.models import OutputFormat


def _date_bounds(assessment: CandidateAssessment) -> tuple[str, str]:
    dates = sorted(b.date for b in assessment.breaches if b.date)
    if not dates:
        return "", ""
    return dates[0], dates[-1]


def _all_incident_sources(assessment: CandidateAssessment) -> str:
    seen: dict[str, None] = {}
    for breach in assessment.breaches:
        for src in breach.sources:
            seen.setdefault(src, None)
    return ",".join(seen.keys())


def format_leaks_txt(report: LeaksReport) -> str:
    """Formatuje ranking kandydatów do czytelnego tekstu posortowanego malejąco."""
    if not report.assessments:
        return ""
    lines: list[str] = []
    for item in report.assessments:
        flags_str = f" | flagi={','.join(item.flags)}" if item.flags else ""
        breaches_str = f" | wycieki={len(item.breaches)}" if item.breaches else ""
        us_str = ""
        if item.user_scanner and item.user_scanner.get("status") == "ok":
            us_str = f" | us={item.user_scanner.get('registered_count', 0)}"
        u_str = f" | u={item.source_username}" if item.source_username else ""
        reasons_short = "; ".join(item.reasons[:3])
        lines.append(
            f"[{item.score:3d}/100 | {item.confidence}] {item.email}"
            f"{u_str}{breaches_str}{us_str}{flags_str} — {reasons_short}"
        )
    return "\n".join(lines) + "\n"


def format_leaks_csv(report: LeaksReport) -> str:
    """Formatuje spłaszczony raport rankingowy do CSV."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        [
            "email",
            "score",
            "confidence",
            "breach_count",
            "sources",
            "oldest_date",
            "newest_date",
            "infostealer_hit",
            "ghunt_status",
            "us_status",
            "us_registered_count",
            "us_categories",
            "us_error_count",
            "us_pivots",
            "pattern_type",
            "source_username",
            "maigret_status",
            "maigret_found_count",
            "maigret_clues",
            "id_gravatar",
            "id_openpgp_vks",
            "id_ubuntu_hkp",
            "id_github",
            "id_gitlab",
            "id_keybase",
            "id_score_delta",
            "id_clues",
            "api_free_sources_hit",
            "dorking_hit",
            "b2b_finder_hit",
            "deliverability_status",
            "catch_all",
            "pdl_exists",
            "emailrep_score",
            "api_free_score_delta",
            "flags",
            "reasons",
        ]
    )
    for item in report.assessments:
        oldest, newest = _date_bounds(item)
        ghunt_status = item.ghunt_summary["status"] if item.ghunt_summary else ""
        us = item.user_scanner or {}
        us_status = str(us.get("status") or "")
        us_reg = us.get("registered_count", "") if us else ""
        us_cats = ",".join(us.get("registered_categories") or []) if us else ""
        us_errs = us.get("error_count", "") if us else ""
        us_pivots = len(us.get("discovered_pivots") or []) if us else ""
        mh = item.maigret_hint or {}
        mh_status = str(mh.get("status") or "")
        mh_count = mh.get("found_count", "") if mh else ""
        mh_clues = ",".join(mh.get("matched_clues") or []) if mh else ""
        ident = item.identity or {}
        id_grav = (ident.get("gravatar") or {}).get("status", "") if ident else ""
        id_vks = (ident.get("openpgp_vks") or {}).get("status", "") if ident else ""
        id_hkp = (ident.get("ubuntu_hkp") or {}).get("status", "") if ident else ""
        id_gh = (ident.get("github_match") or {}).get("match_type", "") if ident else ""
        id_gl = (ident.get("gitlab_match") or {}).get("match_type", "") if ident else ""
        id_kb = (ident.get("keybase_match") or {}).get("username", "") if ident else ""
        id_delta = ident.get("score_delta", "") if ident else ""
        id_clues = ",".join(ident.get("matched_clues") or []) if ident else ""
        fa = item.free_apis or {}
        fa_srcs = ",".join(fa.get("sources_hit") or []) if fa else ""
        fa_dork = bool(fa.get("dorking_hit")) if fa else ""
        fa_b2b = bool(fa.get("b2b_finder_hit")) if fa else ""
        fa_deliv = str(fa.get("deliverability_status") or "") if fa else ""
        fa_ca = bool(fa.get("catch_all")) if fa else ""
        fa_pdl = bool(fa.get("pdl_exists")) if fa else ""
        fa_er = str(fa.get("emailrep_score") or "") if fa else ""
        fa_delta = fa.get("score_delta", "") if fa else ""
        writer.writerow(
            [
                item.email,
                item.score,
                item.confidence,
                len(item.breaches),
                _all_incident_sources(item),
                oldest,
                newest,
                bool(item.infostealer.get("email_hit")),
                ghunt_status,
                us_status,
                us_reg,
                us_cats,
                us_errs,
                us_pivots,
                item.pattern_type,
                item.source_username or "",
                mh_status,
                mh_count,
                mh_clues,
                id_grav,
                id_vks,
                id_hkp,
                id_gh,
                id_gl,
                id_kb,
                id_delta,
                id_clues,
                fa_srcs,
                fa_dork,
                fa_b2b,
                fa_deliv,
                fa_ca,
                fa_pdl,
                fa_er,
                fa_delta,
                ",".join(item.flags),
                " | ".join(item.reasons),
            ]
        )
    return buffer.getvalue()


def format_leaks_json(report: LeaksReport) -> str:
    """Formatuje pełny raport wycieków i rankingu do ustrukturyzowanego JSON."""
    payload: dict[str, object] = {
        "metadata": report.metadata,
        "warnings": report.warnings,
        "results": [asdict(item) for item in report.assessments],
    }
    if report.maigret is not None:
        payload["maigret"] = report.maigret
    if report.identity_summary is not None:
        payload["identity_summary"] = report.identity_summary
    if report.free_api_results is not None:
        payload["free_api_results"] = report.free_api_results
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def format_leaks_result(report: LeaksReport, output_format: OutputFormat) -> str:
    """Wybiera odpowiedni formater dla raportu z potoku wycieków."""
    if output_format == OutputFormat.TXT:
        return format_leaks_txt(report)
    if output_format == OutputFormat.CSV:
        return format_leaks_csv(report)
    if output_format == OutputFormat.JSON:
        return format_leaks_json(report)
    if output_format == OutputFormat.HTML:
        from namesur.html_report import render_leaks_html

        return render_leaks_html(report)
    raise ValueError(f"Nieobsługiwany format wyjściowy: {output_format}")


def format_leaks_summary(report: LeaksReport, top_n: int = 10) -> str:
    """Tworzy czytelne podsumowanie przebiegu i ostrzeżenia (EN domyślnie, `--pl` PL)."""
    from namesur.i18n import tr, translate_status_value

    meta = report.metadata
    default_disclaimer = tr(
        "Ranking is a heuristic probability estimate based on public metadata, not proof of email ownership.",
        meta.get("disclaimer", ""),
    )
    from namesur import term

    body_lines = [
        default_disclaimer,
        (
            f"{tr('Candidates', 'Kandydaci')}: {tr('input', 'wejście')}={meta.get('candidates_input', 0)}, "
            f"{tr('unique', 'unikalni')}={meta.get('candidates_unique', 0)}, "
            f"{tr('deduplicated before network', 'usunięte duplikaty przed siecią')}={meta.get('duplicates_removed_before_network', 0)}."
        ),
        (
            f"{tr('Enabled sources', 'Aktywne źródła')}: {', '.join(meta.get('enabled_providers') or [])} "
            f"| LeakCheck hash SHA-256[:24]: {tr('yes', 'tak') if meta.get('leakcheck_hashed') else tr('no', 'nie')}."
        ),
    ]

    catalogs = meta.get("catalogs") or {}
    body_lines.append(
        f"{tr('Catalogs', 'Katalogi')}: HIBP={catalogs.get('hibp_entries', 0)} ({catalogs.get('hibp_status', 'n/a')}), "
        f"XposedOrNot={catalogs.get('xposedornot_entries', 0)} ({catalogs.get('xposedornot_status', 'n/a')})."
    )

    budget = meta.get("xposedornot_budget")
    if isinstance(budget, dict):
        body_lines.append(
            f"{tr('XposedOrNot budget', 'Budżet XposedOrNot')}: {tr('hour', 'godzina')} {budget['used_last_hour']}/{budget['hourly_limit']} "
            f"({tr('remaining', 'zostało')} {budget['remaining_hour']}), {tr('day', 'dzień')} {budget['used_last_day']}/{budget['daily_limit']} "
            f"({tr('remaining', 'zostało')} {budget['remaining_day']})."
        )

    for warning in report.warnings:
        body_lines.append(term.style(f"! {tr('Note', 'Uwaga')}: {warning}", term.YELLOW))

    if report.assessments:
        body_lines.append("")
        body_lines.append(
            term.style(
                f"{tr('Top', 'Top')} {min(top_n, len(report.assessments))} {tr('candidates (heuristic ranking):', 'kandydatów (heurystyczne typowanie):')}",
                term.BOLD,
            )
        )
        for idx, item in enumerate(report.assessments[:top_n], 1):
            years = extract_years([b.date for b in item.breaches])
            span = f" ({years[0]}–{years[-1]})" if len(years) >= 2 else (f" ({years[0]})" if years else "")
            flag_note = f" [{', '.join(item.flags)}]" if item.flags else ""
            conf_lbl = translate_status_value(item.confidence)
            body_lines.append(
                f"  {idx:2d}. {term.style(item.email, term.BOLD)} — {item.score}/100 ({term.color_badge(conf_lbl)}){span}{flag_note}"
            )

    return term.box(
        tr("Leak Check Summary (--leaks)", "Podsumowanie sprawdzania wycieków (--leaks)"),
        [ln for ln in body_lines if ln is not None],
        border_code=term.CYAN,
        title_code=term.BOLD + term.CYAN,
    )
