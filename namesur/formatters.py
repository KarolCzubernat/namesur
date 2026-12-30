"""Formatery wyjściowe: TXT, CSV oraz JSON."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict

from namesur.models import DepthLevel, GenerationResult, OutputFormat


def format_txt(result: GenerationResult) -> str:
    """Formatuje wyniki jako jeden adres e-mail na linię."""
    if not result.emails:
        return ""
    return "\n".join(item.email for item in result.emails) + "\n"


def format_csv(result: GenerationResult) -> str:
    """Formatuje wyniki do CSV z nagłówkiem."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["email", "local_part", "domain", "pattern", "score"])
    for item in result.emails:
        writer.writerow([item.email, item.local_part, item.domain, item.pattern, item.score])
    return buffer.getvalue()


def format_json(result: GenerationResult, depth: DepthLevel | None = None) -> str:
    """Formatuje wyniki do czytelnego JSON wraz z metadanymi."""
    metadata: dict[str, object] = {
        "count": len(result.emails),
        "total_raw": result.total_raw,
        "total_valid_unique": result.total_valid_unique,
        "truncated": result.truncated,
    }
    if depth is not None:
        metadata["depth"] = depth.value

    payload = {
        "metadata": metadata,
        "results": [asdict(item) for item in result.emails],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def format_result(
    result: GenerationResult,
    output_format: OutputFormat,
    depth: DepthLevel | None = None,
) -> str:
    """Wybiera odpowiedni formater na podstawie zadanego formatu wyjściowego."""
    if output_format == OutputFormat.TXT:
        return format_txt(result)
    if output_format == OutputFormat.CSV:
        return format_csv(result)
    if output_format == OutputFormat.JSON:
        return format_json(result, depth=depth)
    if output_format == OutputFormat.HTML:
        from namesur.html_report import render_generation_html

        return render_generation_html(result, depth=depth)
    raise ValueError(f"Nieobsługiwany format wyjściowy: {output_format}")
