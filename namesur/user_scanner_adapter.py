"""Opcjonalny adapter CLI integrujący namesur z lokalnym `user-scanner` (email-only).

Moduł korzysta wyłącznie z biblioteki standardowej Pythona 3.10+ i jest ładowany
dopiero po użyciu flagi `--user-scanner` (lub wybraniu tej opcji w kreatorze).

Ważne założenia (zweryfikowane na lokalnej wersji user-scanner 1.5.2.7):
- Uruchamiany wyłącznie w trybie skanowania e-maili (`-ef`), bez skanowania username'ów.
- Wywołuje binarkę przez `subprocess.run(..., stdin=subprocess.DEVNULL)`, żeby
  interaktywne monity aktualizacji PyPI lub modułów `loud` nigdy nie zawiesiły potoku.
- Nie przekazuje flag `--hudson`, `--leakcheck` ani `--allow-loud`, aby nie dublować
  zapytań z modułu `--leaks` i nie wysyłać niechcianych powiadomień.
- Obsługuje zarówno pojedynczy plik JSON (`out.json`), jak i pliki per cel
  (`out_001_<slug>.json`), które `user-scanner 1.5.2.7` tworzy przy `-ef` dla >1 adresu.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from namesur.leaks.models import CandidateAssessment, LeaksReport
from namesur.leaks.providers import is_public_email_domain
from namesur.leaks.scoring import GENERIC_PATTERNS
from namesur.models import EmailResult
from namesur.normalize import expand_keyword_tokens, expand_name_tokens
from namesur.providers import canonical_local_part

DEFAULT_USER_SCANNER_CACHE_PATH = (
    Path.home() / ".cache" / "namesur_osint" / "user_scanner_cache.sqlite3"
)

# Statusy spotykane w wynikach e-mail i cross-scan (porównywane bez wielkości liter)
_REGISTERED_STATUSES = frozenset({"registered", "found", "taken"})
_NOT_REGISTERED_STATUSES = frozenset({"not registered", "not found", "available"})
_ERROR_STATUSES = frozenset({"error", "failed", "timeout"})
_SKIPPED_STATUSES = frozenset({"skipped"})

# Flagi zabronione w standardowej integracji (brak dublowania z --leaks i brak loud)
FORBIDDEN_USER_SCANNER_FLAGS: frozenset[str] = frozenset(
    {"--hudson", "--leakcheck", "--allow-loud"}
)

_VERSION_RE = re.compile(r"(\d+(?:\.\d+)+)")


@dataclass(frozen=True)
class UserScannerScoringWeights:
    """Konfigurowalne wagi punktowe dla wyników `user-scanner` (mail-only)."""

    first_hit: int = 6          # 1 trafienie Registered
    hits_2_to_3: int = 4        # dodatkowe punkty przy 2–3 trafieniach
    hits_4_to_6: int = 4        # dodatkowe punkty przy 4–6 trafieniach
    hits_7_plus: int = 3        # dodatkowe punkty przy 7+ trafieniach
    diversity_2_cats: int = 3   # bonus za trafienia w 2 różnych kategoriach
    diversity_3_cats: int = 6   # bonus za trafienia w 3+ różnych kategoriach
    max_base_cap: int = 23      # twardy sufit bazowego wkładu user-scanner (bez synergii)
    zero_hits_penalty: int = -4 # umiarkowana kara tylko przy wysokim pokryciu
    min_coverage_for_penalty: float = 0.7
    min_checked_for_penalty: int = 10
    synergy_bonus: int = 5      # >=2 kategorie + potwierdzenie z GHunt lub --leaks
    cross_scan_match_bonus: int = 6  # zweryfikowany pivot pasujący do danych użytkownika
    incomplete_error_ratio: float = 0.5


DEFAULT_US_WEIGHTS = UserScannerScoringWeights()


@dataclass(frozen=True)
class UserScannerOptions:
    """Konfiguracja uruchomienia lokalnego narzędzia `user-scanner`."""

    binary_path: str | None = None
    limit: int = 15
    categories: tuple[str, ...] = ()
    modules: tuple[str, ...] = ()
    delay: float = 0.5
    concurrency: int = 6
    request_timeout: int = 15
    process_timeout: int = 300
    cross_scan: bool = False
    use_cache: bool = True
    cache_path: Path | None = None
    cache_ttl_seconds: int = 86_400  # 24 h
    user_tokens: tuple[str, ...] = ()  # tokeny użytkownika do korelacji cross-scan
    proxy_url: str | None = None       # pojedyncze opcjonalne proxy (-P)


@dataclass
class UserScannerHit:
    """Pojedyncze potwierdzone trafienie `Registered` dla adresu e-mail."""

    site_name: str
    category: str
    url: str = ""
    reason: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "site_name": self.site_name,
            "category": self.category,
            "url": self.url,
            "reason": self.reason,
        }


@dataclass
class UserScannerEmailSummary:
    """Zagregowany wynik skanu `user-scanner` dla jednego kandydata e-mail."""

    email: str
    status: str = "not_scanned"  # ok | unavailable | error | timeout | not_scanned
    registered_count: int = 0
    not_registered_count: int = 0
    error_count: int = 0
    skipped_count: int = 0
    total_modules: int = 0
    coverage: float = 0.0
    registered_categories: list[str] = field(default_factory=list)
    hits: list[UserScannerHit] = field(default_factory=list)
    discovered_pivots: list[dict[str, Any]] = field(default_factory=list)
    from_cache: bool = False
    score_delta: int = 0
    incomplete_scan: bool = False
    error_message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "registered_count": self.registered_count,
            "not_registered_count": self.not_registered_count,
            "error_count": self.error_count,
            "skipped_count": self.skipped_count,
            "total_modules": self.total_modules,
            "coverage": round(self.coverage, 3),
            "registered_categories": list(self.registered_categories),
            "hits": [h.to_dict() for h in self.hits],
            "discovered_pivots": list(self.discovered_pivots),
            "from_cache": self.from_cache,
            "score_delta": self.score_delta,
            "incomplete_scan": self.incomplete_scan,
            "error_message": self.error_message,
        }


@dataclass
class UserScannerReport:
    """Wynik zbiorczy etapu `user-scanner`."""

    status: str = "ok"  # ok | unavailable | error | timeout | aborted | skipped
    binary_path: str | None = None
    version: str = "unknown"
    selected_emails: list[str] = field(default_factory=list)
    summaries: dict[str, UserScannerEmailSummary] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    aborted: bool = False


# ─────────────────────────────────────────────────────────────
#  Lokalny cache SQLite dla wyników user-scanner
# ─────────────────────────────────────────────────────────────

class UserScannerCache:
    """Prosty cache SQLite z kluczem (canonical_email, version, scope_key)."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else DEFAULT_USER_SCANNER_CACHE_PATH
        self.in_memory_fallback = False
        self._conn = self._open_connection()
        self._init_schema()

    def _open_connection(self) -> sqlite3.Connection:
        if str(self.db_path) == ":memory:":
            return sqlite3.connect(":memory:")
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            return sqlite3.connect(str(self.db_path))
        except (OSError, sqlite3.Error):
            self.in_memory_fallback = True
            return sqlite3.connect(":memory:")

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS us_cache (
                    canonical_email TEXT NOT NULL,
                    version TEXT NOT NULL,
                    scope_key TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    fetched_at REAL NOT NULL,
                    PRIMARY KEY (canonical_email, version, scope_key)
                )
                """
            )

    def get(
        self,
        canonical_email: str,
        version: str,
        scope_key: str,
        ttl_seconds: int,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        ts = time.time() if now is None else now
        row = self._conn.execute(
            """
            SELECT payload, fetched_at FROM us_cache
            WHERE canonical_email = ? AND version = ? AND scope_key = ?
            """,
            (canonical_email, version, scope_key),
        ).fetchone()
        if not row:
            return None
        payload_str, fetched_at = row
        if ttl_seconds > 0 and (ts - float(fetched_at)) > ttl_seconds:
            return None
        try:
            parsed = json.loads(payload_str)
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None

    def set(
        self,
        canonical_email: str,
        version: str,
        scope_key: str,
        payload: dict[str, Any],
        now: float | None = None,
    ) -> None:
        ts = time.time() if now is None else now
        with self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO us_cache
                    (canonical_email, version, scope_key, payload, fetched_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (canonical_email, version, scope_key, json.dumps(payload, ensure_ascii=False), ts),
            )

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> UserScannerCache:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.close()


# ─────────────────────────────────────────────────────────────
#  Wykrywanie binarki, wersji i budowanie polecenia CLI
# ─────────────────────────────────────────────────────────────

def resolve_user_scanner_binary(custom_path: str | None = None) -> tuple[str | None, str]:
    """Znajduje `user-scanner`: flaga CLI -> `.tools/venvs/user-scanner` -> `sys.executable.parent` -> `PATH` -> macOS."""
    if custom_path:
        expanded = str(Path(custom_path).expanduser())
        if Path(expanded).is_file():
            return expanded, ""
        found_custom = shutil.which(custom_path)
        if found_custom:
            return found_custom, ""
        return (
            None,
            f"Nie znaleziono 'user-scanner' pod podaną ścieżką: {custom_path}. "
            "Sprawdź ścieżkę lub pomiń --user-scanner-path.",
        )

    project_root = Path(__file__).resolve().parent.parent
    exe_names = ("user-scanner.exe", "user-scanner") if os.name == "nt" else ("user-scanner",)
    sub_dir = "Scripts" if os.name == "nt" else "bin"
    for directory in (
        project_root / ".tools" / "venvs" / "user-scanner" / sub_dir,
        Path(sys.executable).parent,
    ):
        for name in exe_names:
            candidate = directory / name
            if candidate.is_file():
                return str(candidate), ""

    found = shutil.which("user-scanner")
    if found:
        return found, ""

    for fallback in (
        Path.home() / ".local" / "bin" / "user-scanner",
        Path("/opt/homebrew/bin/user-scanner"),
        Path("/usr/local/bin/user-scanner"),
    ):
        if fallback.is_file():
            return str(fallback), ""

    return (
        None,
        "Nie znaleziono polecenia 'user-scanner' w .tools/venvs/user-scanner, .venv ani w PATH. "
        "Uruchom ./install.sh (lub: pipx install user-scanner) albo wskaż ścieżkę przez --user-scanner-path.",
    )


def get_user_scanner_version(binary_path: str, timeout: int = 10) -> str:
    """Odczytuje wersję lokalnie zainstalowanego `user-scanner`."""
    try:
        proc = subprocess.run(
            [binary_path, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
        match = _VERSION_RE.search(combined)
        return match.group(1) if match else "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def build_scope_key(options: UserScannerOptions) -> str:
    """Tworzy deterministyczny klucz zakresu skanu dla cache."""
    parts = [
        f"cat={','.join(sorted(c.lower() for c in options.categories)) or 'all'}",
        f"mod={','.join(sorted(m.lower() for m in options.modules)) or 'all'}",
        f"cross={'1' if options.cross_scan else '0'}",
    ]
    return ";".join(parts)


def build_user_scanner_command(
    binary_path: str,
    email_file: Path,
    output_file: Path,
    options: UserScannerOptions,
) -> list[str]:
    """Buduje bezpieczne polecenie `user-scanner` (email-only, bez --hudson/--leakcheck)."""
    cmd: list[str] = [
        binary_path,
        "-ef",
        str(email_file),
        "-f",
        "json",
        "-o",
        str(output_file),
        "--all",
        "-d",
        str(max(0.0, options.delay)),
        "-C",
        str(max(1, min(500, options.concurrency))),
        "-t",
        str(max(1, options.request_timeout)),
    ]

    if options.categories:
        cmd.extend(["-c", ",".join(c.strip().lower() for c in options.categories if c.strip())])
    if options.modules:
        cmd.extend(["-m", ",".join(m.strip().lower() for m in options.modules if m.strip())])
    if options.cross_scan:
        cmd.extend(["--cross-scan", "--cross-links", "verified", "--cross-depth", "1"])

    # Zabezpieczenie obronne: te flagi nigdy nie mogą trafić do procesu
    forbidden_present = FORBIDDEN_USER_SCANNER_FLAGS.intersection(cmd)
    if forbidden_present:
        raise RuntimeError(f"Zabronione flagi user-scanner: {sorted(forbidden_present)}")

    return cmd


# ─────────────────────────────────────────────────────────────
#  Parsowanie JSON (lista lub zagnieżdżony słownik)
# ─────────────────────────────────────────────────────────────

def _extract_records_from_payload(payload: Any) -> list[dict[str, Any]]:
    """Wyciąga listę rekordów z JSON zarówno dla tablicy, jak i obiektu."""
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]

    if isinstance(payload, dict):
        for key in ("results", "data", "records", "items"):
            val = payload.get(key)
            if isinstance(val, list):
                return [item for item in val if isinstance(item, dict)]
        # Słownik mapujący email -> lista rekordów
        collected: list[dict[str, Any]] = []
        for key, val in payload.items():
            if isinstance(val, list):
                for item in val:
                    if isinstance(item, dict):
                        entry = dict(item)
                        if "@" in key and "email" not in entry:
                            entry["email"] = key
                        collected.append(entry)
        return collected

    return []


def _canonicalize_email(email: str) -> str:
    lowered = email.strip().lower()
    if "@" not in lowered:
        return lowered
    local, domain = lowered.split("@", 1)
    return f"{canonical_local_part(local, domain, validate_providers=True)}@{domain}"


def _summary_from_dict(email: str, data: dict[str, Any], from_cache: bool = False) -> UserScannerEmailSummary:
    hits = [
        UserScannerHit(
            site_name=str(h.get("site_name") or ""),
            category=str(h.get("category") or "Other"),
            url=str(h.get("url") or ""),
            reason=str(h.get("reason") or ""),
        )
        for h in (data.get("hits") or [])
        if isinstance(h, dict)
    ]
    return UserScannerEmailSummary(
        email=email,
        status=str(data.get("status") or "ok"),
        registered_count=int(data.get("registered_count") or 0),
        not_registered_count=int(data.get("not_registered_count") or 0),
        error_count=int(data.get("error_count") or 0),
        skipped_count=int(data.get("skipped_count") or 0),
        total_modules=int(data.get("total_modules") or 0),
        coverage=float(data.get("coverage") or 0.0),
        registered_categories=list(data.get("registered_categories") or []),
        hits=hits,
        discovered_pivots=list(data.get("discovered_pivots") or []),
        from_cache=from_cache,
        incomplete_scan=bool(data.get("incomplete_scan", False)),
        error_message=str(data.get("error_message") or ""),
    )


def parse_user_scanner_json(
    payloads: list[Any],
    target_emails: list[str],
    weights: UserScannerScoringWeights = DEFAULT_US_WEIGHTS,
) -> dict[str, UserScannerEmailSummary]:
    """Parsuje jedną lub więcej odpowiedzi JSON z `user-scanner` (email-only)."""
    target_by_canon = {_canonicalize_email(e): e for e in target_emails}
    summaries: dict[str, UserScannerEmailSummary] = {
        e: UserScannerEmailSummary(email=e, status="ok") for e in target_emails
    }
    cats_by_email: dict[str, dict[str, str]] = {e: {} for e in target_emails}
    seen_hits: dict[str, set[tuple[str, str]]] = {e: set() for e in target_emails}
    seen_pivots: dict[str, set[tuple[str, str, str]]] = {e: set() for e in target_emails}

    for payload in payloads:
        records = _extract_records_from_payload(payload)
        # Jeśli plik pochodzi z cross-scanu jednego seed_target, próbujemy ustalić właściciela pivotów
        file_seed_email: str | None = None
        for rec in records:
            rec_email = str(rec.get("email") or "").strip()
            if rec_email:
                matched = target_by_canon.get(_canonicalize_email(rec_email))
                if matched:
                    file_seed_email = matched
                    break

        for rec in records:
            status_raw = str(rec.get("status") or "").strip().lower()
            site_name = str(rec.get("site_name") or "").strip()
            category = str(rec.get("category") or "Other").strip() or "Other"
            url = str(rec.get("url") or "").strip()
            reason = str(rec.get("reason") or "").strip()
            rec_email = str(rec.get("email") or "").strip()
            rec_username = str(rec.get("username") or "").strip()

            # Rekordy pivotu z cross-scanu (username lub wtórny adres e-mail)
            canon_email = _canonicalize_email(rec_email) if rec_email else ""
            if rec_email and canon_email in target_by_canon:
                target_email = target_by_canon[canon_email]
                summary = summaries[target_email]
                if status_raw in _REGISTERED_STATUSES:
                    hit_key = (site_name.lower(), url.lower())
                    if hit_key not in seen_hits[target_email]:
                        seen_hits[target_email].add(hit_key)
                        summary.registered_count += 1
                        summary.hits.append(
                            UserScannerHit(
                                site_name=site_name,
                                category=category,
                                url=url,
                                reason=reason,
                            )
                        )
                        cats_by_email[target_email].setdefault(category.lower(), category)
                elif status_raw in _NOT_REGISTERED_STATUSES:
                    summary.not_registered_count += 1
                elif status_raw in _ERROR_STATUSES:
                    summary.error_count += 1
                elif status_raw in _SKIPPED_STATUSES:
                    summary.skipped_count += 1
            elif (rec_username or rec_email) and status_raw in _REGISTERED_STATUSES:
                # Zapisujemy odkryty pivot osobno — bez mutowania listy kandydatów
                owner = file_seed_email or (target_emails[0] if len(target_emails) == 1 else None)
                if owner is None:
                    continue
                pivot_kind = "email" if rec_email else "username"
                pivot_val = rec_email if rec_email else rec_username
                pivot_key = (pivot_kind, pivot_val.lower(), site_name.lower())
                if pivot_key not in seen_pivots[owner]:
                    seen_pivots[owner].add(pivot_key)
                    summaries[owner].discovered_pivots.append(
                        {
                            "type": pivot_kind,
                            "value": pivot_val,
                            "site_name": site_name,
                            "category": category,
                            "url": url,
                            "verified": True,
                        }
                    )

    for email, summary in summaries.items():
        summary.registered_categories = sorted(cats_by_email[email].values())
        attempted = summary.registered_count + summary.not_registered_count + summary.error_count
        summary.total_modules = attempted + summary.skipped_count
        if attempted > 0:
            summary.coverage = (summary.registered_count + summary.not_registered_count) / attempted
            error_ratio = summary.error_count / attempted
            summary.incomplete_scan = error_ratio > weights.incomplete_error_ratio
        else:
            summary.coverage = 0.0
            summary.incomplete_scan = False

    return summaries


# ─────────────────────────────────────────────────────────────
#  Uruchamianie skanu wsadowego (subprocess + cache + cleanup)
# ─────────────────────────────────────────────────────────────

def _deduplicate_canonical_emails(emails: list[str]) -> list[str]:
    seen: set[str] = set()
    unique: list[str] = []
    for email in emails:
        canon = _canonicalize_email(email)
        if canon in seen:
            continue
        seen.add(canon)
        unique.append(email)
    return unique


def _collect_json_outputs(output_dir: Path, requested_output: Path) -> list[Any]:
    """Odczytuje pojedynczy plik `out.json` lub pliki `out_001_*.json`."""
    candidates: list[Path] = []
    if requested_output.is_file():
        candidates.append(requested_output)
    stem = requested_output.stem
    for path in sorted(output_dir.glob(f"{stem}_*.json")):
        if path.is_file() and path not in candidates:
            candidates.append(path)

    payloads: list[Any] = []
    for path in candidates:
        try:
            text = path.read_text(encoding="utf-8", errors="replace").strip()
            if text:
                payloads.append(json.loads(text))
        except (OSError, json.JSONDecodeError):
            continue
    return payloads


def run_user_scanner_scan(
    candidate_emails: list[str],
    options: UserScannerOptions,
    cache: UserScannerCache | None = None,
) -> UserScannerReport:
    """Skanuje top-N zdeduplikowanych adresów przez lokalny `user-scanner` (email-only)."""
    unique_emails = _deduplicate_canonical_emails(candidate_emails)
    selected = unique_emails[: max(0, options.limit)] if options.limit > 0 else []

    if not selected:
        return UserScannerReport(
            status="skipped",
            warnings=["Brak kandydatów wybranych do sprawdzenia w user-scanner (limit=0 lub pusta lista)."],
        )

    binary, err_msg = resolve_user_scanner_binary(options.binary_path)
    if binary is None:
        return UserScannerReport(
            status="unavailable",
            selected_emails=selected,
            summaries={
                e: UserScannerEmailSummary(email=e, status="unavailable", error_message=err_msg)
                for e in selected
            },
            warnings=[err_msg],
        )

    version = get_user_scanner_version(binary)
    scope_key = build_scope_key(options)

    own_cache = cache is None
    active_cache = cache or UserScannerCache(db_path=options.cache_path)
    warnings: list[str] = []
    if active_cache.in_memory_fallback:
        warnings.append("Brak dostępu do zapisu cache user-scanner — użyto cache w pamięci.")

    summaries: dict[str, UserScannerEmailSummary] = {}
    to_scan: list[str] = []

    try:
        for email in selected:
            if options.use_cache:
                cached = active_cache.get(
                    _canonicalize_email(email),
                    version,
                    scope_key,
                    options.cache_ttl_seconds,
                )
                if cached is not None:
                    summaries[email] = _summary_from_dict(email, cached, from_cache=True)
                    continue
            to_scan.append(email)

        if not to_scan:
            return UserScannerReport(
                status="ok",
                binary_path=binary,
                version=version,
                selected_emails=selected,
                summaries=summaries,
                warnings=warnings,
            )

        report_status = "ok"
        aborted = False

        with tempfile.TemporaryDirectory(prefix="namesur_us_") as tmpdir:
            tmp_path = Path(tmpdir)
            email_file = tmp_path / "emails.txt"
            output_file = tmp_path / "us_results.json"
            email_file.write_text("\n".join(to_scan) + "\n", encoding="utf-8")

            cmd = build_user_scanner_command(binary, email_file, output_file, options)
            if options.proxy_url:
                proxy_file = tmp_path / "proxy.txt"
                proxy_file.write_text(options.proxy_url.strip() + "\n", encoding="utf-8")
                cmd.extend(["-P", str(proxy_file)])

            try:
                proc = subprocess.run(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=options.process_timeout,
                )
                if proc.returncode != 0:
                    report_status = "error"
                    snippet = (proc.stderr or proc.stdout or "").strip().splitlines()
                    detail = snippet[-1] if snippet else f"kod wyjścia {proc.returncode}"
                    warnings.append(f"user-scanner zakończył się z błędem (kod {proc.returncode}): {detail}")
            except subprocess.TimeoutExpired:
                report_status = "timeout"
                warnings.append(
                    f"Przekroczono limit czasu procesu user-scanner ({options.process_timeout}s) — "
                    "próba odczytu częściowych wyników."
                )
            except KeyboardInterrupt:
                report_status = "aborted"
                aborted = True
                warnings.append("Przerwano skanowanie user-scanner przez użytkownika (Ctrl+C).")
            except OSError as exc:
                report_status = "error"
                warnings.append(f"Nie udało się uruchomić user-scanner: {exc}")

            payloads = _collect_json_outputs(tmp_path, output_file)

        if payloads:
            parsed = parse_user_scanner_json(payloads, to_scan)
            for email, summary in parsed.items():
                if report_status in {"timeout", "error", "aborted"} and summary.total_modules == 0:
                    summary.status = report_status
                summaries[email] = summary
                if summary.status == "ok" and summary.total_modules > 0 and not summary.incomplete_scan:
                    active_cache.set(
                        _canonicalize_email(email),
                        version,
                        scope_key,
                        summary.to_dict(),
                    )
        else:
            for email in to_scan:
                summaries[email] = UserScannerEmailSummary(
                    email=email,
                    status=report_status if report_status != "ok" else "error",
                    error_message="Brak pliku wynikowego JSON z user-scanner.",
                )

        return UserScannerReport(
            status=report_status,
            binary_path=binary,
            version=version,
            selected_emails=selected,
            summaries=summaries,
            warnings=warnings,
            aborted=aborted,
        )
    finally:
        if own_cache:
            active_cache.close()


# ─────────────────────────────────────────────────────────────
#  Logiczny scoring (diminishing returns, sufit, kolizja nazwisk)
# ─────────────────────────────────────────────────────────────

def compute_user_scanner_base_points(
    summary: UserScannerEmailSummary,
    weights: UserScannerScoringWeights = DEFAULT_US_WEIGHTS,
) -> int:
    """Oblicza bazowy wkład punktowy z malejącym przyrostem i twardym sufitem."""
    if summary.status != "ok":
        return 0

    reg = summary.registered_count
    if reg <= 0:
        if (
            not summary.incomplete_scan
            and summary.coverage >= weights.min_coverage_for_penalty
            and (summary.registered_count + summary.not_registered_count) >= weights.min_checked_for_penalty
        ):
            return weights.zero_hits_penalty
        return 0

    pts = weights.first_hit
    if reg >= 2:
        pts += weights.hits_2_to_3
    if reg >= 4:
        pts += weights.hits_4_to_6
    if reg >= 7:
        pts += weights.hits_7_plus

    num_cats = len(summary.registered_categories)
    if num_cats >= 3:
        pts += weights.diversity_3_cats
    elif num_cats == 2:
        pts += weights.diversity_2_cats

    return min(weights.max_base_cap, pts)


def find_matching_pivot_tokens(
    pivots: list[dict[str, Any]],
    user_tokens: tuple[str, ...],
) -> list[str]:
    """Zwraca tokeny użytkownika dopasowane do zweryfikowanych pivotów cross-scan."""
    normalized_tokens: dict[str, None] = {}
    for tok in expand_keyword_tokens(user_tokens):
        if len(tok.value) >= 3:
            normalized_tokens.setdefault(tok.value, None)
    for tok in expand_name_tokens(user_tokens):
        if len(tok.value) >= 3:
            normalized_tokens.setdefault(tok.value, None)

    matched: list[str] = []
    for pivot in pivots:
        if not pivot.get("verified", False):
            continue
        haystack = f"{pivot.get('value', '')} {pivot.get('url', '')}".lower()
        for tok in normalized_tokens:
            if tok in haystack and tok not in matched:
                matched.append(tok)
    return matched


def build_baseline_assessments(
    emails: list[EmailResult],
    ghunt_results: list[dict[str, Any]] | None = None,
) -> list[CandidateAssessment]:
    """Tworzy bazową listę ocen (używane gdy `--user-scanner` działa bez `--leaks`)."""
    from namesur.leaks.scoring import score_candidate

    ghunt_by_canon: dict[str, dict[str, Any]] = {}
    for entry in ghunt_results or []:
        raw_email = str(entry.get("email") or "").strip().lower()
        if "@" in raw_email:
            ghunt_by_canon[_canonicalize_email(raw_email)] = entry

    assessments: list[CandidateAssessment] = []
    seen: set[str] = set()
    for item in emails:
        canon = _canonicalize_email(item.email)
        if canon in seen:
            continue
        seen.add(canon)
        assessment = score_candidate(
            email=item,
            provider_outcomes={},
            breaches=[],
            exposed_categories=[],
            infostealer_summary={"email_hit": False, "matched_usernames": [], "domain_hit": False},
            ghunt_entry=ghunt_by_canon.get(canon),
        )
        assessments.append(assessment)

    assessments.sort(key=lambda a: (-a.score, a.email))
    return assessments


def apply_user_scanner_to_assessments(
    assessments: list[CandidateAssessment],
    us_report: UserScannerReport,
    user_tokens: tuple[str, ...] = (),
    has_user_keyword: bool = False,
    weights: UserScannerScoringWeights = DEFAULT_US_WEIGHTS,
) -> list[CandidateAssessment]:
    """Łączy wyniki `user-scanner` z ocenami kandydatów, aktualizując score i reasons."""
    summary_by_canon = {
        _canonicalize_email(email): summary for email, summary in us_report.summaries.items()
    }

    for assessment in assessments:
        canon = _canonicalize_email(assessment.email)
        summary = summary_by_canon.get(canon)
        if summary is None:
            continue

        cats_str = ", ".join(summary.registered_categories) or "brak"
        cov_pct = round(summary.coverage * 100)
        delta = 0

        if summary.status in {"unavailable", "error", "timeout", "aborted"} and summary.total_modules == 0:
            assessment.provider_statuses["user_scanner"] = "error"
            assessment.reasons.append(
                f"user-scanner: niedostępny lub błąd ({summary.status}) — brak wpływu na ocenę"
            )
            summary.score_delta = 0
            assessment.user_scanner = summary.to_dict()
            continue

        assessment.provider_statuses["user_scanner"] = (
            "hit" if summary.registered_count > 0 else "not_found"
        )

        # 1. Punkty bazowe (diminishing returns + twardy sufit)
        base_pts = compute_user_scanner_base_points(summary, weights=weights)
        delta += base_pts

        if summary.registered_count > 0:
            assessment.reasons.append(
                f"user-scanner: {summary.registered_count} trafień [{cats_str}], "
                f"{summary.error_count} błędów, pokrycie {cov_pct}% "
                f"({base_pts:+d} pkt; sufit bazowy {weights.max_base_cap})"
            )
        elif base_pts < 0:
            assessment.reasons.append(
                f"user-scanner: 0 trafień przy pokryciu {cov_pct}% ({base_pts:+d} pkt)"
            )
        else:
            assessment.reasons.append(
                f"user-scanner: 0 trafień, {summary.error_count} błędów, pokrycie {cov_pct}% (0 pkt)"
            )

        if summary.incomplete_scan:
            if "niepełny_skan" not in assessment.flags:
                assessment.flags.append("niepełny_skan")
            assessment.reasons.append(
                f"Uwaga (niepełny_skan): >{int(weights.incomplete_error_ratio * 100)}% modułów zwróciło błąd — "
                "brak kary za małą liczbę trafień"
            )

        # 2. Bonus za synergię z GHunt / --leaks
        leaks_confirmed = any(
            assessment.provider_statuses.get(p) == "hit"
            for p in ("leakcheck", "xposedornot", "hudsonrock")
        )
        ghunt_confirmed = bool(
            assessment.ghunt_summary and assessment.ghunt_summary.get("status") == "EXISTS"
        )
        if len(summary.registered_categories) >= 2 and (leaks_confirmed or ghunt_confirmed):
            delta += weights.synergy_bonus
            assessment.reasons.append(
                f"Synergia wieloźródłowa: user-scanner (>=2 kategorie) + GHunt/--leaks (+{weights.synergy_bonus} pkt)"
            )

        # 3. Opcjonalna korelacja z cross-scan (tylko gdy dopasowano token użytkownika)
        matched_pivot_tokens = find_matching_pivot_tokens(summary.discovered_pivots, user_tokens)
        if matched_pivot_tokens:
            delta += weights.cross_scan_match_bonus
            assessment.reasons.append(
                f"user-scanner cross-scan: zweryfikowany pivot pasuje do danych ({', '.join(matched_pivot_tokens[:3])}) "
                f"(+{weights.cross_scan_match_bonus} pkt)"
            )

        # 4. Kolizja nazwiska — odróżnienie „konto istnieje” od „to konto tej osoby”
        has_digits = any(ch.isdigit() for ch in assessment.local_part)
        has_anchor = (
            has_digits
            or has_user_keyword
            or not is_public_email_domain(assessment.domain)
            or ghunt_confirmed
            or bool(matched_pivot_tokens)
        )
        is_generic_collision = (
            assessment.pattern in GENERIC_PATTERNS
            and not has_anchor
            and summary.registered_count > 0
        )
        if is_generic_collision and "kolizja_nazwiska" not in assessment.flags:
            assessment.flags.append("kolizja_nazwiska")
            assessment.reasons.append(
                "Ostrzeżenie (kolizja_nazwiska): rejestracje w serwisach potwierdzają istnienie skrzynki, "
                "ale dla ogólnego wzorca nie dowodzą, że należy ona do tej konkretnej osoby"
            )

        summary.score_delta = delta
        assessment.score = max(0, min(100, assessment.score + delta))
        assessment.user_scanner = summary.to_dict()

        # Aktualizacja etykiety pewności (bez pompowania do 'wysokie' wyłącznie przez user-scanner)
        has_strong_external = leaks_confirmed or ghunt_confirmed or bool(matched_pivot_tokens)
        if summary.registered_count > 0:
            if is_generic_collision and not has_strong_external:
                assessment.confidence = "średnie" if assessment.score >= 40 else "niskie"
            elif has_strong_external and assessment.score >= 70:
                assessment.confidence = "wysokie"
            elif assessment.score >= 45:
                assessment.confidence = "średnie"
            else:
                assessment.confidence = "niskie"
        elif assessment.confidence == "nie_sprawdzono" and not summary.incomplete_scan:
            assessment.confidence = "brak_sygnałów"

    assessments.sort(key=lambda a: (-a.score, a.email))
    return assessments


def format_user_scanner_summary(us_report: UserScannerReport) -> str:
    """Zwięzłe podsumowanie etapu `user-scanner` (EN domyślnie, `--pl` PL)."""
    from namesur.i18n import tr

    lines = [
        f"=== {tr('user-scanner Summary', 'Podsumowanie user-scanner')} ({tr('version', 'wersja')}: {us_report.version}, status: {us_report.status}) ==="
    ]
    for warning in us_report.warnings:
        lines.append(f"{tr('Note', 'Uwaga')}: {warning}")
    for email in us_report.selected_emails:
        summary = us_report.summaries.get(email)
        if not summary:
            continue
        if summary.status in {"unavailable", "error", "timeout", "aborted"} and summary.total_modules == 0:
            lines.append(f"  - {email}: [{summary.status}] {summary.error_message}")
            continue
        cats = ", ".join(summary.registered_categories) or tr("none", "brak")
        cache_tag = " [cache]" if summary.from_cache else ""
        incomplete_tag = f" [{tr('incomplete_scan', 'niepełny_skan')}]" if summary.incomplete_scan else ""
        pivot_tag = (
            f", {tr('pivots', 'pivoty')}: {len(summary.discovered_pivots)}"
            if summary.discovered_pivots
            else ""
        )
        lines.append(
            f"  - {email}: {summary.registered_count} {tr('hits', 'trafień')} [{cats}], "
            f"{summary.error_count} {tr('errors', 'błędów')}, {tr('coverage', 'pokrycie')} {round(summary.coverage * 100)}%"
            f"{pivot_tag} ({summary.score_delta:+d} {tr('pts', 'pkt')}){cache_tag}{incomplete_tag}"
        )
    return "\n".join(lines)


def merge_user_scanner_metadata(report: LeaksReport, us_report: UserScannerReport) -> None:
    """Dopisuje metadane i ostrzeżenia `user-scanner` do wspólnego obiektu LeaksReport."""
    report.metadata["user_scanner"] = {
        "status": us_report.status,
        "version": us_report.version,
        "selected_count": len(us_report.selected_emails),
        "aborted": us_report.aborted,
    }
    for warning in us_report.warnings:
        if warning not in report.warnings:
            report.warnings.append(warning)
    if us_report.aborted:
        report.aborted = True
