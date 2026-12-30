"""Opcjonalna warstwa 33 integracji z darmowym kluczem API (`--need-api-free`).

Wszystkie moduły opierają się wyłącznie na bibliotece standardowej Pythona 3.10+.
Klucze API nigdy nie są logowane ani zapisywane do raportów wyjściowych.
"""

from namesur.free_apis.keys import (
    KeyStore,
    format_keys_status,
    load_api_keys,
    mask_secret,
    run_configure_keys_wizard,
    verify_configured_keys,
)
from namesur.free_apis.pipeline import (
    FreeApiOptions,
    FreeApiReport,
    apply_free_apis_to_assessments,
    format_free_api_summary,
    parse_free_api_providers_arg,
    run_free_api_pipeline,
)
from namesur.free_apis.registry import API_REGISTRY, ALL_FREE_API_IDS, ApiServiceSpec

__all__ = [
    "API_REGISTRY",
    "ALL_FREE_API_IDS",
    "ApiServiceSpec",
    "FreeApiOptions",
    "FreeApiReport",
    "KeyStore",
    "apply_free_apis_to_assessments",
    "format_free_api_summary",
    "format_keys_status",
    "load_api_keys",
    "mask_secret",
    "parse_free_api_providers_arg",
    "run_configure_keys_wizard",
    "run_free_api_pipeline",
    "verify_configured_keys",
]
