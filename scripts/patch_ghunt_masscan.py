#!/usr/bin/env python3
"""Idempotentny patcher wyłączający moduł Google Maps w sklonowanym `GHUNT-Masscan`.

Zachowuje samego GHunta i jego wewnętrzne biblioteki w stanie nienaruszonym.
Używany przez `install.sh`, `install.ps1` oraz diagnostykę `--doctor`.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

PATCH_MARKER = "GOOGLE_MAPS_DISABLED_BY_NAMESUR = True"

_MAPS_PATTERNS = (
    "fetch_maps_cities",
    "extract_cities_from_html",
    "--no-maps-scrape",
    "google.com/maps/contrib",
)


def is_maps_disabled(script_path: Path) -> bool:
    """Sprawdza, czy `ghunt-masscan.py` nie zawiera aktywnego scrapingu Google Maps."""
    if not script_path.is_file():
        return False
    text = script_path.read_text(encoding="utf-8", errors="replace")
    return not any(marker in text for marker in _MAPS_PATTERNS)


def _remove_function(source: str, func_name: str) -> str:
    pattern = re.compile(rf"^def {re.escape(func_name)}\(.*?(?=^def |\Z)", re.M | re.S)
    return pattern.sub("", source)


def patch_ghunt_masscan(repo_dir: Path) -> tuple[bool, str]:
    """Wyłącza funkcje Google Maps w `ghunt-masscan.py` w sposób idempotentny.

    Zwraca ``(zmodyfikowano, komunikat)``.
    """
    script_path = repo_dir / "ghunt-masscan.py"
    if not script_path.is_file():
        return False, f"Nie znaleziono pliku {script_path}."

    original = script_path.read_text(encoding="utf-8", errors="replace")
    if is_maps_disabled(script_path):
        return False, f"Google Maps już wyłączone w {script_path}."

    # Usuwamy funkcje i stałe scrapera Google Maps oraz flagę --no-maps-scrape
    patched = original
    for fn in ("fetch_maps_cities", "extract_cities_from_html", "format_city_inline"):
        patched = _remove_function(patched, fn)

    patched = re.sub(r"^MAPS_HEADERS\s*=\s*\{.*?\}\n", "", patched, flags=re.M | re.S)
    patched = re.sub(r".*--no-maps-scrape.*\n", "", patched)
    patched = re.sub(r".*google\.com/maps/contrib.*\n", "", patched)
    patched = re.sub(r".*fetch_maps_cities.*\n", "", patched)
    patched = re.sub(r".*format_city_inline.*\n", "", patched)
    patched = re.sub(r".*\"maps\"\s*:.*\n", "", patched)

    # Odfiltruj "Maps" z listy usług i flag
    patched = patched.replace(
        'result["services"] = re.findall(r"-\\s*(\\w+)", svc_section.group(1))',
        'result["services"] = [s for s in re.findall(r"-\\s*(\\w+)", svc_section.group(1)) if s.lower() != "maps"]',
    )
    patched = patched.replace(
        'result["raw_flags"] = re.findall(r"\\[-\\]\\s*(.+)", raw_output)',
        'result["raw_flags"] = [f for f in re.findall(r"\\[-\\]\\s*(.+)", raw_output) if "maps" not in f.lower()]',
    )

    if PATCH_MARKER not in patched:
        patched = f"# {PATCH_MARKER}\n" + patched

    script_path.write_text(patched, encoding="utf-8")

    # Upewnij się, że nie pozostały znane wzorce Maps
    if not is_maps_disabled(script_path):
        return False, (
            f"Ostrzeżenie: po patchowaniu {script_path} nadal zawiera odniesienia do Google Maps "
            "(upstream mógł zmienić strukturę pliku)."
        )
    return True, f"Wyłączono moduł Google Maps w {script_path}."


def main() -> int:
    parser = argparse.ArgumentParser(description="Wyłącza Google Maps w sklonowanym GHUNT-Masscan.")
    parser.add_argument("repo_dir", type=Path, help="Ścieżka katalogu GHUNT-Masscan.")
    parser.add_argument("--check", action="store_true", help="Tylko sprawdź status bez modyfikacji.")
    args = parser.parse_args()

    script_path = args.repo_dir / "ghunt-masscan.py"
    if args.check:
        ok = is_maps_disabled(script_path)
        print("OK (Google Maps wyłączone)" if ok else "BRAK / Google Maps aktywne")
        return 0 if ok else 1

    changed, msg = patch_ghunt_masscan(args.repo_dir)
    print(msg)
    return 0 if (changed or is_maps_disabled(script_path)) else 1


if __name__ == "__main__":
    raise SystemExit(main())
