"""Pakiet opcjonalnej korelacji tożsamości (`--identity`) oparty na 6 bezkluczowych API."""

from namesur.identity.models import (
    ALL_IDENTITY_PROVIDERS,
    DEFAULT_IDENTITY_WEIGHTS,
    IdentityOptions,
    IdentityReport,
    IdentityScoringWeights,
)
from namesur.identity.pipeline import (
    apply_identity_to_assessments,
    format_identity_summary,
    parse_identity_providers_arg,
    run_identity_pipeline,
)

__all__ = [
    "ALL_IDENTITY_PROVIDERS",
    "DEFAULT_IDENTITY_WEIGHTS",
    "IdentityOptions",
    "IdentityReport",
    "IdentityScoringWeights",
    "apply_identity_to_assessments",
    "format_identity_summary",
    "parse_identity_providers_arg",
    "run_identity_pipeline",
]
