"""Pakiet opcjonalnej integracji z darmowymi publicznymi API wycieków i infostealerów.

Wszystkie moduły korzystają wyłącznie z biblioteki standardowej Pythona 3.10+
i nie obsługują haseł ani płatnych endpointów wymagających kluczy API.
"""

from namesur.leaks.formatters import (
    format_leaks_csv,
    format_leaks_json,
    format_leaks_result,
    format_leaks_summary,
    format_leaks_txt,
)
from namesur.leaks.models import (
    ALL_LEAK_PROVIDERS,
    BreachIncident,
    CandidateAssessment,
    LeakOptions,
    LeaksReport,
    ProviderOutcome,
)
from namesur.leaks.pipeline import parse_providers_arg, run_leak_pipeline

__all__ = [
    "ALL_LEAK_PROVIDERS",
    "BreachIncident",
    "CandidateAssessment",
    "LeakOptions",
    "LeaksReport",
    "ProviderOutcome",
    "format_leaks_csv",
    "format_leaks_json",
    "format_leaks_result",
    "format_leaks_summary",
    "format_leaks_txt",
    "parse_providers_arg",
    "run_leak_pipeline",
]
