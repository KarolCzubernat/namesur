"""Tryb v2: kompleksowe sprawdzenie jednego konkretnego adresu e-mail (`--email`)."""

from namesur.single_email.analysis import (
    analyze_email_address,
    derive_username_from_email,
    extract_rich_artifacts,
    lookup_domain_mx,
    strip_sensitive_recursive,
    validate_single_email,
)
from namesur.single_email.formatters import (
    format_single_email_result,
    format_single_email_summary,
)
from namesur.single_email.models import SingleEmailOptions, SingleEmailReport
from namesur.single_email.pipeline import (
    build_single_email_plan,
    run_single_email_pipeline,
)

__all__ = [
    "SingleEmailOptions",
    "SingleEmailReport",
    "analyze_email_address",
    "build_single_email_plan",
    "derive_username_from_email",
    "extract_rich_artifacts",
    "format_single_email_result",
    "format_single_email_summary",
    "lookup_domain_mx",
    "run_single_email_pipeline",
    "strip_sensitive_recursive",
    "validate_single_email",
]
