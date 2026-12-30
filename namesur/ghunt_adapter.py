"""Opcjonalny adapter integrujący generator namesur z narzędziem GHUNT-Masscan.

Moduł korzysta wyłącznie z biblioteki standardowej Pythona i jest ładowany
dopiero wtedy, gdy użytkownik włączy sprawdzanie (`--check-ghunt` / `--verify`
lub odpowie twierdząco w trybie interaktywnym).
"""

from __future__ import annotations

import csv
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from namesur.domains import (
    MICROSOFT_DOMAINS,
    MICROSOFT_REGIONAL_DOMAINS,
    PROTON_ALIAS_DOMAINS,
    PROTON_DOMAINS,
    TUTA_DOMAINS,
)
from namesur.models import EmailResult, OutputFormat

GOOGLE_DOMAINS: frozenset[str] = frozenset({"gmail.com", "googlemail.com"})
APPLE_DOMAINS: frozenset[str] = frozenset({"icloud.com", "me.com", "mac.com"})
GHUNT_EXCLUDED_DOMAINS: frozenset[str] = frozenset(
    {
        *PROTON_DOMAINS,
        *PROTON_ALIAS_DOMAINS,
        *TUTA_DOMAINS,
        *MICROSOFT_DOMAINS,
        *MICROSOFT_REGIONAL_DOMAINS,
    }
)

PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
TOOLS_GHUNT_MASSCAN_SCRIPT: Path = PROJECT_ROOT / ".tools" / "GHUNT-Masscan" / "ghunt-masscan.py"
DEFAULT_GHUNT_SCRIPT: Path = PROJECT_ROOT / "ghunt_masscan" / "ghunt-masscan.py"


def resolve_ghunt_masscan_script(custom_path: Path | None = None) -> Path | None:
    """Znajduje `ghunt-masscan.py`: jawna ścieżka -> `.tools/GHUNT-Masscan` -> `ghunt_masscan/`."""
    if custom_path is not None:
        return custom_path if custom_path.is_file() else None
    for candidate in (TOOLS_GHUNT_MASSCAN_SCRIPT, DEFAULT_GHUNT_SCRIPT):
        if candidate.is_file():
            return candidate
    return None


def resolve_ghunt_binary() -> str | None:
    """Znajduje binarkę `ghunt`: `.tools/venvs/ghunt-masscan` -> `sys.executable.parent` -> `PATH` -> macOS."""
    exe_names = ("ghunt.exe", "ghunt") if os.name == "nt" else ("ghunt",)
    sub_dir = "Scripts" if os.name == "nt" else "bin"
    for directory in (
        PROJECT_ROOT / ".tools" / "venvs" / "ghunt-masscan" / sub_dir,
        Path(sys.executable).parent,
    ):
        for name in exe_names:
            candidate = directory / name
            if candidate.is_file():
                return str(candidate)

    found = shutil.which("ghunt")
    if found:
        return found

    for fallback in (
        Path.home() / ".local" / "bin" / "ghunt",
        Path("/opt/homebrew/bin/ghunt"),
        Path("/usr/local/bin/ghunt"),
    ):
        if fallback.is_file():
            return str(fallback)
    return None


class GHuntIntegrationError(RuntimeError):
    """Bazowy błąd integracji z GHUNT-Masscan."""


class GHuntNotInstalledError(GHuntIntegrationError):
    """Nie znaleziono polecenia `ghunt` w PATH."""


class GHuntScriptMissingError(GHuntIntegrationError):
    """Nie znaleziono skryptu ghunt-masscan.py."""


@dataclass(frozen=True)
class GHuntOptions:
    """Konfiguracja wywołania GHUNT-Masscan."""

    scope: str = "all"  # "all" (domyślnie — konta Google mogą używać iCloud/WP/Onet/itd.) | "google"
    delay: float = 2.0
    timeout: int = 60
    only_existing: bool = False
    script_path: Path | None = None
    check_ghunt_binary: bool = True


@dataclass
class GHuntScanResult:
    """Wynik zbiorczego sprawdzania adresów przez GHUNT-Masscan."""

    results: list[dict[str, Any]] = field(default_factory=list)
    scan_info: dict[str, Any] = field(default_factory=dict)
    selected_count: int = 0
    skipped_count: int = 0
    exit_code: int = 0
    aborted: bool = False
    error_message: str | None = None


def filter_emails_for_ghunt(
    emails: list[EmailResult],
    scope: str = "all",
) -> tuple[list[EmailResult], int]:
    """Filtruje adresy przed przekazaniem do GHunt.

    - ``scope == "all"`` (domyślnie): przekazuje domeny Google, Apple iCloud oraz
      polskie portale, **pomijając** rodziny Proton, Tuta, Microsoft oraz aliasy
      Proton Pass/SimpleLogin.
    - ``scope == "google"``: pozostawia tylko ``gmail.com`` i ``googlemail.com``.
    """
    normalized_scope = scope.lower().strip()
    if normalized_scope == "all":
        selected = [
            item for item in emails if item.domain.lower() not in GHUNT_EXCLUDED_DOMAINS
        ]
        return selected, len(emails) - len(selected)
    if normalized_scope != "google":
        raise ValueError(
            f"Nieznany zakres GHunt: '{scope}'. Dostępne opcje: google, all."
        )

    selected = [item for item in emails if item.domain.lower() in GOOGLE_DOMAINS]
    skipped = len(emails) - len(selected)
    return selected, skipped


def _resolve_status(entry: dict[str, Any]) -> str:
    if entry.get("error"):
        return "ERROR"
    if entry.get("exists"):
        return "EXISTS"
    return "NOT_FOUND"


def _normalize_entries(raw_results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Dodaje jednoznaczne pole `status` i usuwa ewentualne resztki sekcji Maps."""
    normalized: list[dict[str, Any]] = []
    for item in raw_results:
        cleaned = dict(item)
        cleaned.pop("maps", None)
        if "services" in cleaned and isinstance(cleaned["services"], list):
            cleaned["services"] = [
                svc for svc in cleaned["services"] if str(svc).lower() != "maps"
            ]
        cleaned["status"] = _resolve_status(cleaned)
        normalized.append(cleaned)
    return normalized


def _exit_code_message(exit_code: int) -> str | None:
    if exit_code == 0:
        return None
    if exit_code == 2:
        return (
            "Błąd autoryzacji/sesji GHunt. Uruchom 'ghunt login', aby odświeżyć "
            "tokeny/ciasteczka sesji."
        )
    if exit_code == 3:
        return (
            "Wykryto limit zapytań (rate limiting) lub blokadę po stronie Google. "
            "Skanowanie zatrzymano, aby uniknąć blokady konta/IP. Zwiększ --ghunt-delay "
            "lub spróbuj później."
        )
    if exit_code == 127:
        return (
            "Nie znaleziono polecenia 'ghunt' w PATH. Zainstaluj je przez "
            "'pip install ghunt', a następnie zaloguj się poleceniem 'ghunt login'."
        )
    if exit_code == 130:
        return "Skanowanie GHUNT-Masscan zostało przerwane przez użytkownika."
    return f"GHUNT-Masscan zakończył działanie z kodem błędu {exit_code}."


def run_ghunt_scan(
    emails: list[EmailResult],
    options: GHuntOptions,
    stream_output: bool = True,
) -> GHuntScanResult:
    """Przekazuje adresy do GHUNT-Masscan przez tymczasowy plik i parsuje wyniki."""
    if options.delay < 0:
        raise ValueError("Opóźnienie --ghunt-delay nie może być ujemne.")
    if options.timeout <= 0:
        raise ValueError("Limit czasu --ghunt-timeout musi być większy od zera.")

    selected, skipped = filter_emails_for_ghunt(emails, scope=options.scope)
    if not selected:
        return GHuntScanResult(
            results=[],
            scan_info={
                "ghunt_scope": options.scope,
                "selected_count": 0,
                "skipped_non_google": skipped,
                "google_maps_disabled": True,
                "aborted": False,
                "stats": {"total": 0, "existing": 0, "not_found": 0, "errors": 0},
            },
            selected_count=0,
            skipped_count=skipped,
            exit_code=0,
            aborted=False,
        )

    script_path = resolve_ghunt_masscan_script(options.script_path)
    if script_path is None:
        raise GHuntScriptMissingError(
            "Nie znaleziono skryptu GHUNT-Masscan (sprawdzono .tools/GHUNT-Masscan oraz ghunt_masscan/). "
            "Uruchom ./install.sh."
        )

    ghunt_binary = resolve_ghunt_binary() if options.check_ghunt_binary else shutil.which("ghunt")
    if options.check_ghunt_binary and ghunt_binary is None:
        raise GHuntNotInstalledError(
            "Nie znaleziono narzędzia 'ghunt' w .tools/venvs/ghunt-masscan ani w PATH.\n"
            "Uruchom ./install.sh (lub: pip install ghunt), a następnie: ghunt login"
        )

    with tempfile.TemporaryDirectory(prefix="namesur_ghunt_") as tmpdir:
        tmp_path = Path(tmpdir)
        input_file = tmp_path / "emails.txt"
        output_file = tmp_path / "ghunt_results.json"

        input_file.write_text(
            "\n".join(item.email for item in selected) + "\n",
            encoding="utf-8",
        )

        command: list[str] = [
            sys.executable,
            str(script_path),
            "--input",
            str(input_file),
            "--output",
            str(output_file),
            "--delay",
            str(options.delay),
            "--timeout",
            str(options.timeout),
        ]
        if options.only_existing:
            command.append("--only-existing")

        exit_code = 0
        aborted = False

        sub_env = os.environ.copy()
        if ghunt_binary:
            bin_dir = str(Path(ghunt_binary).parent)
            sub_env["PATH"] = f"{bin_dir}{os.pathsep}{sub_env.get('PATH', '')}"

        try:
            with subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=sub_env,
            ) as process:
                try:
                    assert process.stdout is not None
                    for line in process.stdout:
                        if stream_output:
                            sys.stderr.write(line)
                            sys.stderr.flush()
                    exit_code = process.wait()
                except KeyboardInterrupt:
                    aborted = True
                    exit_code = 130
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait()
        except KeyboardInterrupt:
            aborted = True
            exit_code = 130

        payload: dict[str, Any] = {}
        if output_file.is_file():
            try:
                payload = json.loads(output_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise GHuntIntegrationError(
                    f"Nie udało się sparsować pliku wynikowego GHUNT-Masscan: {exc}"
                ) from exc

    raw_scan_info = dict(payload.get("scan_info") or {})
    raw_results = payload.get("results") or []
    normalized_results = _normalize_entries(raw_results)

    raw_stats = raw_scan_info.get("stats") or {
        "total": len(selected),
        "existing": sum(1 for r in normalized_results if r["status"] == "EXISTS"),
        "not_found": sum(1 for r in normalized_results if r["status"] == "NOT_FOUND"),
        "errors": sum(1 for r in normalized_results if r["status"] == "ERROR"),
    }

    aborted = bool(aborted or raw_scan_info.get("aborted") or exit_code in (2, 3, 130))
    scan_info: dict[str, Any] = {
        **raw_scan_info,
        "ghunt_scope": options.scope,
        "selected_count": len(selected),
        "skipped_non_google": skipped,
        "google_maps_disabled": True,
        "aborted": aborted,
        "stats": raw_stats,
    }

    return GHuntScanResult(
        results=normalized_results,
        scan_info=scan_info,
        selected_count=len(selected),
        skipped_count=skipped,
        exit_code=exit_code,
        aborted=aborted,
        error_message=_exit_code_message(exit_code),
    )


def format_ghunt_txt(scan_result: GHuntScanResult) -> str:
    """Formatuje wyniki weryfikacji GHunt jako czytelny tekst (jedna linia na adres)."""
    lines: list[str] = []
    for entry in scan_result.results:
        status = entry["status"]
        email = entry.get("email", "")
        if status == "EXISTS":
            profile = entry.get("profile") or {}
            details: list[str] = []
            if profile.get("gaia_id"):
                details.append(f"gaia_id={profile['gaia_id']}")
            if profile.get("last_edit"):
                details.append(f"ostatnia_edycja={profile['last_edit']}")
            services = entry.get("services") or []
            if services:
                details.append(f"usługi={','.join(services)}")
            if entry.get("calendar_public"):
                details.append("kalendarz=publiczny")
            suffix = f" | {' | '.join(details)}" if details else ""
            lines.append(f"[EXISTS] {email}{suffix}")
        elif status == "ERROR":
            err = entry.get("error_type") or "error"
            lines.append(f"[ERROR:{err}] {email}")
        else:
            lines.append(f"[NOT_FOUND] {email}")

    return ("\n".join(lines) + "\n") if lines else ""


def format_ghunt_csv(scan_result: GHuntScanResult) -> str:
    """Formatuje wyniki weryfikacji GHunt do formatu CSV."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        [
            "email",
            "status",
            "exists",
            "gaia_id",
            "last_edit",
            "services",
            "calendar_public",
            "has_custom_picture",
            "error_type",
            "error",
        ]
    )
    for entry in scan_result.results:
        profile = entry.get("profile") or {}
        writer.writerow(
            [
                entry.get("email", ""),
                entry.get("status", ""),
                bool(entry.get("exists", False)),
                profile.get("gaia_id", ""),
                profile.get("last_edit", ""),
                ",".join(entry.get("services") or []),
                bool(entry.get("calendar_public", False)),
                bool(profile.get("has_custom_picture", False)),
                entry.get("error_type", ""),
                entry.get("error", ""),
            ]
        )
    return buffer.getvalue()


def format_ghunt_json(scan_result: GHuntScanResult) -> str:
    """Formatuje wyniki weryfikacji GHunt do formatu JSON."""
    payload = {
        "scan_info": scan_result.scan_info,
        "results": scan_result.results,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def format_ghunt_result(
    scan_result: GHuntScanResult,
    output_format: OutputFormat,
) -> str:
    """Wybiera odpowiedni formater dla wyników weryfikacji GHunt."""
    if output_format == OutputFormat.TXT:
        return format_ghunt_txt(scan_result)
    if output_format == OutputFormat.CSV:
        return format_ghunt_csv(scan_result)
    if output_format == OutputFormat.JSON:
        return format_ghunt_json(scan_result)
    if output_format == OutputFormat.HTML:
        from namesur.html_report import render_ghunt_html

        return render_ghunt_html(scan_result)
    raise ValueError(f"Nieobsługiwany format wyjściowy: {output_format}")


def format_ghunt_summary(scan_result: GHuntScanResult) -> str:
    """Tworzy krótkie podsumowanie skanu GHunt (EN domyślnie, `--pl` PL)."""
    from namesur.i18n import tr

    stats = scan_result.scan_info.get("stats") or {}
    lines = [
        (
            f"{tr('GHunt summary', 'GHunt podsumowanie')}: {tr('checked', 'sprawdzono')} {scan_result.selected_count} "
            f"({tr('skipped non-Google', 'pominięto spoza Google')}: {scan_result.skipped_count}) | "
            f"{tr('existing', 'istniejące')}: {stats.get('existing', 0)}, "
            f"{tr('not found', 'brak')}: {stats.get('not_found', 0)}, "
            f"{tr('errors', 'błędy')}: {stats.get('errors', 0)}."
        )
    ]
    if scan_result.error_message:
        lines.append(f"{tr('Note', 'Uwaga')}: {scan_result.error_message}")
    return "\n".join(lines)
