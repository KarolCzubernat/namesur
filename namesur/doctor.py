"""Lokalna diagnostyka środowiska (`--doctor`) — w 100% offline."""

from __future__ import annotations

import importlib.util
import shutil
import sys
from pathlib import Path
from typing import Any

from namesur import __version__
from namesur.ghunt_adapter import (
    resolve_ghunt_binary,
    resolve_ghunt_masscan_script,
)
from namesur.maigret_adapter import get_maigret_version, resolve_maigret_binary
from namesur.user_scanner_adapter import get_user_scanner_version, resolve_user_scanner_binary

_MAPS_MARKERS = (
    "fetch_maps_cities",
    "extract_cities_from_html",
    "--no-maps-scrape",
    "google.com/maps/contrib",
)


def _check_maps_disabled(script_path: Path) -> bool:
    if not script_path.is_file():
        return False
    content = script_path.read_text(encoding="utf-8", errors="replace")
    return not any(marker in content for marker in _MAPS_MARKERS)


def _check_cache_writable() -> tuple[bool, str]:
    cache_dir = Path.home() / ".cache" / "namesur_osint"
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        probe = cache_dir / ".doctor_write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return True, str(cache_dir)
    except OSError as exc:
        return False, f"{cache_dir} ({exc})"


def collect_doctor_report() -> tuple[list[dict[str, Any]], int]:
    """Zbiera lokalny raport diagnostyczny bez wykonywania zapytań sieciowych."""
    checks: list[dict[str, Any]] = []
    exit_code = 0

    # 1. Python
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    py_ok = sys.version_info >= (3, 10)
    in_venv = sys.prefix != sys.base_prefix
    if not py_ok:
        exit_code = 1
    checks.append(
        {
            "name": "Python (>=3.10)",
            "status": "OK" if py_ok else "BRAK",
            "detail": f"{py_ver} ({'venv' if in_venv else 'systemowy'}: {sys.executable})",
            "fix": "" if py_ok else "Zainstaluj Python 3.10+ (np. brew install python@3.12).",
        }
    )

    # 2. Rdzeń namesur
    checks.append(
        {
            "name": "Rdzeń namesur",
            "status": "OK",
            "detail": f"wersja {__version__} (biblioteka standardowa)",
            "fix": "",
        }
    )

    # 3. user-scanner
    us_bin, _ = resolve_user_scanner_binary(None)
    if us_bin:
        us_ver = get_user_scanner_version(us_bin)
        checks.append(
            {
                "name": "user-scanner",
                "status": "OK",
                "detail": f"v{us_ver} ({us_bin})",
                "fix": "",
            }
        )
    else:
        checks.append(
            {
                "name": "user-scanner",
                "status": "BRAK",
                "detail": "nie znaleziono binarki",
                "fix": "./install.sh  (lub ./install.sh --skip-ghunt --skip-maigret)",
            }
        )

    # 4. maigret
    mg_bin, _ = resolve_maigret_binary(None)
    if mg_bin:
        mg_ver = get_maigret_version(mg_bin)
        checks.append(
            {
                "name": "maigret",
                "status": "OK",
                "detail": f"v{mg_ver} ({mg_bin})",
                "fix": "",
            }
        )
    else:
        checks.append(
            {
                "name": "maigret",
                "status": "BRAK",
                "detail": "nie znaleziono binarki",
                "fix": "./install.sh  (lub ./install.sh --skip-ghunt --skip-user-scanner)",
            }
        )

    # 5. GHUNT-Masscan + ghunt binary + Maps disabled
    ghunt_script = resolve_ghunt_masscan_script(None)
    ghunt_bin = resolve_ghunt_binary()
    if ghunt_script and ghunt_script.is_file():
        maps_off = _check_maps_disabled(ghunt_script)
        maps_label = "Google Maps: wyłączony" if maps_off else "Google Maps: AKTYWNY (uruchom patcher!)"
        bin_label = ghunt_bin if ghunt_bin else "BRAK binarki ghunt"
        status = "OK" if (ghunt_bin and maps_off) else "BRAK"
        fix = ""
        if not ghunt_bin:
            fix = "./install.sh  (oraz jednorazowo: ghunt login)"
        elif not maps_off:
            fix = f"python3 scripts/patch_ghunt_masscan.py {ghunt_script.parent}"
        checks.append(
            {
                "name": "GHUNT-Masscan",
                "status": status,
                "detail": f"{ghunt_script} | {bin_label} | {maps_label}",
                "fix": fix,
            }
        )
    else:
        checks.append(
            {
                "name": "GHUNT-Masscan",
                "status": "BRAK",
                "detail": "nie znaleziono ghunt-masscan.py",
                "fix": "./install.sh  (klonuje do .tools/GHUNT-Masscan i wyłącza Google Maps)",
            }
        )

    # 6. PySocks (opcjonalne dla socks5://)
    has_socks = importlib.util.find_spec("socks") is not None
    checks.append(
        {
            "name": "PySocks (SOCKS5)",
            "status": "OK" if has_socks else "OPCJONALNY BRAK",
            "detail": "dostępne (obsługa socks5:// i socks5h://)" if has_socks else "brak (HTTP/HTTPS proxy nadal działa)",
            "fix": "" if has_socks else ".venv/bin/pip install -e '.[proxy]'",
        }
    )

    # 7. gpg (opcjonalne)
    gpg_bin = shutil.which("gpg")
    checks.append(
        {
            "name": "gpg (opcjonalne)",
            "status": "OK" if gpg_bin else "OPCJONALNY BRAK",
            "detail": gpg_bin if gpg_bin else "nie zainstalowane (VKS działa bez gpg)",
            "fix": "" if gpg_bin else "brew install gnupg  (opcjonalne)",
        }
    )

    # 8. git
    git_bin = shutil.which("git")
    checks.append(
        {
            "name": "git",
            "status": "OK" if git_bin else "BRAK",
            "detail": git_bin if git_bin else "nie znaleziono",
            "fix": "" if git_bin else "Zainstaluj git (xcode-select --install lub apt install git).",
        }
    )

    # 9. Katalog cache
    cache_ok, cache_detail = _check_cache_writable()
    checks.append(
        {
            "name": "Katalog cache",
            "status": "OK" if cache_ok else "BRAK",
            "detail": cache_detail,
            "fix": "" if cache_ok else "Sprawdź uprawnienia zapisu w ~/.cache/namesur_osint.",
        }
    )

    # 10. Klucze API (--need-api-free)
    from namesur.free_apis.keys import load_api_keys
    from namesur.free_apis.registry import API_SERVICES

    key_store = load_api_keys()
    cfg_count = len(key_store.configured_services())
    checks.append(
        {
            "name": "Klucze API",
            "status": "OK" if cfg_count > 0 else "OPCJONALNY BRAK",
            "detail": f"Klucze API (--need-api-free): {cfg_count}/{len(API_SERVICES)}",
            "fix": "" if cfg_count == len(API_SERVICES) else "namesur --keys-status  (lub namesur --configure-keys)",
        }
    )

    return checks, exit_code


def format_doctor_report(checks: list[dict[str, Any]]) -> str:
    """Formatuje czytelną tabelę diagnostyczną (EN domyślnie, `--pl` dla PL)."""
    from namesur.i18n import tr

    lines = [
        f"=== namesur --doctor ({tr('local diagnostics, offline', 'diagnostyka lokalna, offline')}) ===",
        f"{tr('Component', 'Komponent'):<20} {'Status':<16} {tr('Details', 'Szczegóły')}",
        "-" * 78,
    ]
    fixes: list[str] = []
    for item in checks:
        lines.append(f"{item['name']:<20} {item['status']:<16} {item['detail']}")
        if item.get("fix"):
            fixes.append(f"  - {item['name']}: {item['fix']}")
    if fixes:
        lines.append(f"\n{tr('Suggested actions:', 'Sugerowane działania:')}")
        lines.extend(fixes)
    lines.append(
        "\n" + tr(
            "Note: the only manual step for --check-ghunt is a one-time login: ghunt login",
            "Uwaga: jedynym ręcznym krokiem dla --check-ghunt jest jednorazowe logowanie: ghunt login",
        )
    )
    return "\n".join(lines)
