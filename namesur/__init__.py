"""Narzędzie OSINT do generowania permutacji adresów e-mail."""

from namesur.domains import DOMAIN_PRESETS, resolve_domains
from namesur.generator import generate_emails
from namesur.models import (
    DepthLevel,
    EmailResult,
    GenerationInput,
    GenerationResult,
    OutputFormat,
)

__version__ = "1.0.0"

__all__ = [
    "DOMAIN_PRESETS",
    "DepthLevel",
    "EmailResult",
    "GenerationInput",
    "GenerationResult",
    "OutputFormat",
    "__version__",
    "generate_emails",
    "resolve_domains",
]
